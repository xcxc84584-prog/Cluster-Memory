"""Staged MainCore ABC admission contract. No live dispatch registration.
Caller must supply authority-owned connection, policy and current resource P.
This is not a commit permit or a security boundary for arbitrary local code.
"""
import json,time
from common import require
from security_wire import valid_mac,mask,unsigned
from linker.abc_wire import exact,text_id,revision
from linker.managed_wire import digest,number
from .security import session,hexstr
from . import session_activity_task as activity
ROUTES={
    "READ":(8,"read.plan"),
    "INSERT":(4,"mutation.plan"),
    "UPDATE":(5,"mutation.plan"),
    "DELETE":(1,"delete.multi.plan"),
}
def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS abc_admission(
        sid TEXT NOT NULL,rid TEXT NOT NULL,trace TEXT NOT NULL,body TEXT NOT NULL,
        expiry REAL NOT NULL,step INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(sid,rid))""")
    c.execute("""CREATE TABLE IF NOT EXISTS abc_child(
        sid TEXT NOT NULL,rid TEXT NOT NULL,parent TEXT NOT NULL,step INTEGER NOT NULL,
        digest TEXT NOT NULL,PRIMARY KEY(sid,rid))""")
    c.execute("""CREATE TABLE IF NOT EXISTS abc_audit(
        id INTEGER PRIMARY KEY,ts REAL NOT NULL,event TEXT NOT NULL,sid TEXT NOT NULL,
        rid TEXT NOT NULL,trace TEXT NOT NULL,step INTEGER NOT NULL)""")
def authenticate(c,r,pol):
    exact(r,("protocol","request_id","trace_id","target","operation","payload","auth"))
    require(r["protocol"]=="linker/1" and type(r["payload"]) is dict,"INVALID_AUTH","Invalid ABC envelope")
    a=r["auth"];exact(a,("session_id","tag"))
    sid=hexstr(a["session_id"],32);hexstr(a["tag"],64)
    rid=hexstr(r["request_id"],32);trace=hexstr(r["trace_id"],32)
    row,env=session(c,sid,pol)
    require(valid_mac(row[1],{"session_id":sid,"request":unsigned(r)},a["tag"]),"INVALID_MAC","ABC authentication failed")
    return sid,rid,trace,row,env
def unused(c,sid,rid):
    for table in ("abc_admission","abc_child","accepted_requests"):
        require(not c.execute("SELECT 1 FROM "+table+" WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","ABC request already used")
def scope(p):
    exact(p,("S","F","V","I","P","action","command_digest","steps"))
    text_id(p["S"]);text_id(p["F"]);revision(p["V"]);number(p["I"]);number(p["P"]);revision(p["command_digest"])
    require(type(p["action"]) is str and p["action"] in ROUTES,"UNSUPPORTED_OPERATION","ABC action")
    need,op=ROUTES[p["action"]]
    require(type(p["steps"]) is list and len(p["steps"])==3,"INVALID_REQUEST","ABC step count")
    for x,(target,operation) in zip(p["steps"],(("A","command.normalize"),("C",op),("B","footprint.evaluate"))):
        exact(x,("target","operation","payload_digest"))
        require((x["target"],x["operation"])==(target,operation),"ACCESS_DENIED","ABC step route")
        revision(x["payload_digest"])
    require(p["steps"][0]["payload_digest"]==p["command_digest"],"INVALID_REQUEST","Command digest mismatch")
    return need
def current_matches(p,current):
    exact(current,("S","F","V","I","P"))
    require(all(p[k]==current[k] for k in ("S","F","V")) and all(number(p[k])==number(current[k]) for k in ("I","P")),"VERSION_CONFLICT","ABC resource generation changed")
def audit(c,event,sid,rid,trace,step):
    c.execute("INSERT INTO abc_audit(ts,event,sid,rid,trace,step) VALUES(?,?,?,?,?,?)",(time.time(),event,sid,rid,trace,step))
def admit(c,r,pol,current):
    with c:
        c.execute("BEGIN IMMEDIATE")
        sid,rid,trace,row,env=authenticate(c,r,pol)
        require((r["target"],r["operation"])==("ABC","ec.admit"),"ACCESS_DENIED","ABC parent route")
        p=r["payload"];need=scope(p);current_matches(p,current)
        require(mask(row[2])&mask(pol["max_rwxd"])&need==need,"ACCESS_DENIED","ABC session ceiling")
        unused(c,sid,rid)
        require(c.execute("SELECT count(*) FROM abc_admission WHERE sid=?",(sid,)).fetchone()[0]<4096,"RESOURCE_LIMIT","ABC admission quota")
        expiry=min(row[3],time.time()+30)
        activity.consume(c,sid)
        c.execute("INSERT INTO abc_admission(sid,rid,trace,body,expiry) VALUES(?,?,?,?,?)",(sid,rid,trace,json.dumps(p,sort_keys=True),expiry))
        audit(c,"ABC_ADMIT",sid,rid,trace,0)
        return dict(admitted=True,session_id=sid,tecc=env[1],request_id=rid,trace_id=trace,expires=expiry,rwxd=f"{need:04b}",policy_version=row[4],commit_authorized=False)
def child(c,r,pol,current):
    with c:
        c.execute("BEGIN IMMEDIATE")
        sid,rid,trace,row,env=authenticate(c,r,pol)
        p=r["payload"];exact(p,("parent","step","body"))
        parent=hexstr(p["parent"],32)
        require(type(p["step"]) is int and 0<=p["step"]<3 and type(p["body"]) is dict,"INVALID_REQUEST","ABC child step")
        rec=c.execute("SELECT trace,body,expiry,step FROM abc_admission WHERE sid=? AND rid=?",(sid,parent)).fetchone()
        require(rec is not None and rec[0]==trace and rec[2]>time.time(),"ACCESS_DENIED","ABC parent unavailable")
        unused(c,sid,rid)
        root=json.loads(rec[1]);need=scope(root);current_matches(root,current)
        require(mask(row[2])&mask(pol["max_rwxd"])&need==need,"ACCESS_DENIED","ABC session ceiling")
        require(p["step"]==rec[3],"ACCESS_DENIED","ABC step order")
        expected=root["steps"][p["step"]]
        require((r["target"],r["operation"],digest(p["body"]))==(expected["target"],expected["operation"],expected["payload_digest"]),"ACCESS_DENIED","ABC child scope")
        activity.consume(c,sid)
        c.execute("INSERT INTO abc_child VALUES(?,?,?,?,?)",(sid,rid,parent,p["step"],digest(unsigned(r))))
        c.execute("UPDATE abc_admission SET step=step+1 WHERE sid=? AND rid=?",(sid,parent))
        audit(c,"ABC_CHILD",sid,rid,trace,p["step"])
        return dict(admitted=True,session_id=sid,tecc=env[1],trace_id=trace,request_id=rid,step=p["step"],rwxd=f"{need:04b}",commit_authorized=False)
