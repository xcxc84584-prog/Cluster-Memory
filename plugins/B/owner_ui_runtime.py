"""B owner UI boundary: no private key, no ordinary session credential."""
import datetime,getpass,time
from common import call,require,Fault
from linker.b_policy_wire import signed_body
def CP(r,action):
    p=r["payload"]
    if action=="descriptor":require(not p,"INVALID_REQUEST","Descriptor takes no parameters")
    else:signed_body(p,action)
    return p
def VU(r):
    require(r["target"]=="B" and "auth" not in r and "delegation" not in r,"ACCESS_DENIED","Owner UI signature is separate from Agent credentials")
def TrLog(r,task,status,code,start):
    event=dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="EC" if status=="success" else "ERROR",
      plugin="B",task_id=task,ec_id=r["operation"],phase="UI_BOUNDARY",status=status,code=code,account=getpass.getuser(),ip=None,
      request_id=r["request_id"],trace_id=r["trace_id"],duration_ms=round((time.perf_counter()-start)*1000,3))
    try:call("MainCore","log.append",{"events":[event]},r["trace_id"]);return "SAVED"
    except Fault as e:return e.code
def run(r,task,action,cp,vu,ae,trlog):
    start=time.perf_counter()
    try:p=cp(r,action);vu(r);out=ae(r,p)
    except Fault as e:
        trlog(r,task,"error",e.code,start);raise
    # MainCore commits replacement and its audit atomically. A second audit failure
    # must not turn a committed owner update into an apparent failed update.
    return dict(out,adapter_audit_state=trlog(r,task,"success","OK",start))
