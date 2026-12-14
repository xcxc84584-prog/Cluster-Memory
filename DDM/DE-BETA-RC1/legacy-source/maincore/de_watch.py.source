"""Scoped polling and one leased maintenance worker tick.
No stored secrets, no automatic grant, no external daemon.
"""
import time
from contextlib import closing
from common import Fault,request
from security_wire import mac
from linker.managed_wire import digest
from .abc_admission import authenticate
from . import de_watch_store as jobs

def owner(sid,eid,tecc,version,plugin,scope,bound):
    return digest(["de-watch/1",sid,eid,tecc,version,plugin,scope,list(bound)])

def run(c,r,pol,root,authority_db,partition,initial,verify_parent,audit,dispatch):
    sid,rid,trace,eid,tecc,grant,expiry,bound=initial
    p=r["payload"]
    with c:
        c.execute("BEGIN IMMEDIATE");verify_parent(c)
        if p["action"]=="instance.watch.stats":
            result=jobs.stats(c,partition,now=time.time())
            return reply(result)
        job=jobs.claim(c,partition,now=time.time())
        if job is None:return reply(dict(state="IDLE"))
        _,_,_,row,_=authenticate(c,r,pol);secret=row[1]
        verify_parent(c)
    def guard(conn):
        verify_parent(conn);jobs.check(conn,partition,job,now=time.time())
    body={k:job[k] for k in ("id","expected","operation_id")}
    child=request("MainCore","de.instance",dict(plugin=p["plugin"],scope=p["scope"],action="instance.maintain",body=body),trace=trace)
    child["auth"]=dict(session_id=sid,tag=mac(secret,{"session_id":sid,"request":child}))
    try:
        with closing(authority_db()) as conn:
            result=dispatch(conn,child,pol,root,authority_db,_watch_guard=guard)["result"]
        state=result["state"];reason="VERIFIED"
    except Fault as exc:
        state=("QUARANTINED" if exc.code=="MAPPING_QUARANTINED" else
               "STALE" if exc.code in ("GENERATION_CONFLICT","INSTANCE_NOT_FOUND","DECLARATION_INACTIVE") else "RETRY")
        reason=exc.code
        result=dict(id=job["id"],state=state,reason=reason)
    # Advisory completion: a crash after FG commit is reconciled by the
    # existing maintenance receipt recovery using the same operation ID.
    with c:
        c.execute("BEGIN IMMEDIATE");guard(c)
        jobs.finish(c,partition,job,state,reason,now=time.time())
        verify_parent(c);audit("VU_NORMAL" if state in ("KEEP","REPAIRED") else "VU_WARNING",reason,"DE_WATCH")
    return reply(result)

def reply(result):
    return dict(result=result,diagnostic=dict(task="DE_WATCH",status="SUCCESS",vu="CHECKED"))
