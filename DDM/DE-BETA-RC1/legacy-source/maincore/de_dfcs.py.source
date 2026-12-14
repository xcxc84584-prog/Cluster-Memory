"""DFCS control EC. No saved MAC, no saved permission, no saved result bytes."""
from contextlib import closing
from common import require,request
from security_wire import mac
from linker.de_dfcs import owner,execute,check,complete,release
from .abc_admission import authenticate

def run(c,r,pol,root,authority_db,initial,verify_parent,audit,dispatch):
    sid,rid,trace,eid,tecc,grant,expiry,bound=initial
    p=r["payload"];action=p["action"];b=p["body"]
    partition=owner(sid,eid,tecc,pol["policy_version"],p["plugin"],p["scope"],bound)
    with c:
        c.execute("BEGIN IMMEDIATE");verify_parent(c)
        result=execute(c,partition,action,b,expiry,policy=pol)
        if action=="instance.dfcs.submit" and b["mode"]=="DD" and not result["duplicate"]:
            result=execute(c,partition,"instance.dfcs.run",dict(id=b["id"]),expiry,policy=pol)
        if "intent" not in result:
            verify_parent(c);audit("VU_NORMAL","SUCCESS","GDFCS_T005")
            return dict(result=result,diagnostic=dict(task="GDFCS_T005",status="SUCCESS",vu="CHECKED"))
        intent,lease=result["intent"],result["lease"]
        _,_,_,row,_=authenticate(c,r,pol)
        secret=row[1]
        verify_parent(c)
    # Read only, in a fresh child EC. No authority DB lock while awaiting FG.
    i=b["id"]
    def guard(conn):
        verify_parent(conn);check(conn,partition,i,lease)
    def finish(conn,out):
        guard(conn)
        result=complete(conn,partition,i,lease,out)
        verify_parent(conn)
        return result
    child=request("MainCore","de.instance",dict(plugin=p["plugin"],scope=p["scope"],**intent),trace=trace)
    child["auth"]=dict(session_id=sid,tag=mac(secret,{"session_id":sid,"request":child}))
    try:
        with closing(authority_db()) as conn:
            result=dispatch(conn,child,pol,root,authority_db,_flow_guard=guard,_flow_complete=finish)
        with c:audit("VU_NORMAL","SUCCESS","GDFCS_T005")
        return result
    except Exception:
        with c:
            c.execute("BEGIN IMMEDIATE");release(c,partition,i,lease)
        raise
