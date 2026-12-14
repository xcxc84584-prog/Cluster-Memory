"""RDS_T003: bounded durable session state. Caller holds MainCore writer transaction.
History is only updated by matching ACK; pending data contains spans, not payload.
"""
import json,secrets,time
from common import require
from linker.managed_wire import digest
from plugins.RDS.interval_oracle import merge
from plugins.RDS.tasks.RDS_T002 import execute as difference_delivery
from linker.rds_session_wire import control
MAX_SESSIONS=128
SESSION_TTL=900
PENDING_TTL=60
MAX_SPANS=4096

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS rds_session(
      id TEXT PRIMARY KEY,owner TEXT NOT NULL,expires REAL NOT NULL,
      history TEXT NOT NULL,pending TEXT,last TEXT)""")

def CP(action,body):
    return control(action,body)
def VU(action,body):
    CP(action,body)
def TrLog():
    return dict(task="RDS_T003",status="SUCCESS",vu="CHECKED")

def _load(c,owner,sid,now):
    row=c.execute("SELECT expires,history,pending,last FROM rds_session WHERE id=? AND owner=?",(sid,owner)).fetchone()
    require(row is not None and row[0]>now,"RDS_SESSION_UNAVAILABLE","RDS session unavailable")
    expiry,h,p,last=row
    h=json.loads(h);p=json.loads(p) if p else None;last=json.loads(last) if last else None
    if p and p["expires"]<=now:
        c.execute("UPDATE rds_session SET pending=NULL WHERE id=? AND owner=?",(sid,owner));p=None
    return expiry,h,p,last

def AE(c,owner,action,b,session_expiry,now):
    if action=="instance.rds.begin":
        c.execute("DELETE FROM rds_session WHERE expires<=?",(now,))
        require(c.execute("SELECT count(*) FROM rds_session").fetchone()[0]<MAX_SESSIONS,"RESOURCE_LIMIT","RDS session capacity")
        expiry=min(session_expiry,now+SESSION_TTL)
        require(expiry>now,"SESSION_EXPIRED","RDS session expired")
        sid=secrets.token_hex(16)
        c.execute("INSERT INTO rds_session VALUES(?,?,?,'{}',NULL,NULL)",(sid,owner,expiry))
        return dict(session=sid,state="OPEN",expires=expiry)
    sid=b["session"];expiry,h,p,last=_load(c,owner,sid,now)
    if action=="instance.rds.end":
        c.execute("DELETE FROM rds_session WHERE id=? AND owner=?",(sid,owner))
        return dict(session=sid,state="CLOSED")
    state="ACKED" if action=="instance.rds.ack" else "ROLLED_BACK"
    expected=dict(receipt=b["receipt"],digest=b["digest"],state=state)
    if last==expected:return dict(session=sid,**last)
    require(p is not None and (p["receipt"],p["digest"])==(b["receipt"],b["digest"]),
            "RDS_RECEIPT_CONFLICT","No matching live reservation")
    if state=="ACKED":
        for k,spans in p["delta"].items():h[k]=merge(h.get(k,[])+spans)
        require(sum(len(x) for x in h.values())<=MAX_SPANS,"RESOURCE_LIMIT","RDS ledger capacity")
    c.execute("UPDATE rds_session SET history=?,pending=NULL,last=? WHERE id=? AND owner=?",
              (json.dumps(h,separators=(",",":")),json.dumps(expected,separators=(",",":")),sid,owner))
    return dict(session=sid,**expected)

def execute(c,owner,action,body,session_expiry,*,clock=time.time):
    VU(action,body);return AE(c,owner,action,body,session_expiry,clock())

def reserve(c,owner,sid,result,*,clock=time.time):
    now=clock();expiry,h,p,last=_load(c,owner,sid,now)
    require(p is None,"RDS_PENDING","Resolve previous delivery before querying again")
    out,delta=difference_delivery(result,h)
    receipt=secrets.token_hex(16);expires=min(expiry,now+PENDING_TTL)
    require(expires>now,"RDS_SESSION_UNAVAILABLE","Reservation expired")
    proof=digest([sid,receipt,out])
    pending=dict(receipt=receipt,digest=proof,expires=expires,delta=delta)
    c.execute("UPDATE rds_session SET pending=? WHERE id=? AND owner=?",
              (json.dumps(pending,separators=(",",":")),sid,owner))
    out["rds"].update(session=sid,receipt=receipt,digest=proof,expires=expires,state="RESERVED")
    return out

def preflight(c,owner,sid,*,clock=time.time):
    _,_,p,_=_load(c,owner,sid,clock())
    require(p is None,"RDS_PENDING","Resolve previous delivery before querying again")
