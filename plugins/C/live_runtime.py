"""Common C live point verification. Geometry only, never a CRUD permit."""
import datetime,time,getpass,os
from common import call,require,Fault
from linker.c_locator_wire import validate,point
from linker.c_locator_client import locate
from linker.abc_wire import revision
from linker.error_contract import envelope
def CP(r):return validate(r["operation"],r["payload"])
def VU(r,g=None):
    if g is None:g=call("MainCore","auth.validate",{"request":r},r["trace_id"])
    require(g["rwxd"]=="1000" and time.time()<g["expires"],"ACCESS_DENIED","C exact read lease required")
    proof=call("MainCore","auth.check",dict(session_id=g["session_id"],request_id=r["request_id"],trace_id=r["trace_id"],operation=r["operation"],rwxd="1000"),r["trace_id"])
    require((proof["rwxd"],proof["tecc"],proof["policy_version"])==("1000",g["tecc"],g["policy_version"]),"ACCESS_DENIED","C authority changed")
    return g
def verify(r,p,result):
    require(type(result) is dict and result.get("format_ref")==p["format_ref"] and result.get("coordinate_version")==p["coordinate_version"],"VERSION_MISMATCH","F binding convention differs")
    v=revision(result.get("revision"));token=revision(result.get("binding_token"))
    require("binding_token" not in p or token==p["binding_token"],"VERSION_MISMATCH","Pinned binding changed")
    require("expected_revision" not in p or v==p["expected_revision"],"REVISION_CHANGED","Pinned resource revision differs")
    n=result.get("size");require(type(n) is int and 0<=n<2**53,"PROTOCOL_ERROR","Invalid F resource size")
    if r["operation"]=="locate.calculate":
        q=point(result.get("coordinate"))
        require(q["S"]==p["storage_id"] and q["V"]==v and p["address"]<n,"PROTOCOL_ERROR","F coordinate outside expected scope")
        addr=p["address"]
    else:
        q=p["coordinate"];addr=result.get("address")
        require(q["V"]==v,"REVISION_CHANGED","Coordinate revision differs")
        require(type(addr) is int and 0<=addr<n,"PROTOCOL_ERROR","F address outside snapshot")
    return dict(coordinate=q,address=addr,revision=v,binding_token=token,format_ref=p["format_ref"],
        coordinate_version=p["coordinate_version"],function_id=result.get("function_id"),size=n,
        location_verified=True,source_authorization="READ_VERIFIED",mutation_authorized=False,
        calibration="source-revision-and-binding-rechecked",snapshot_kind="metadata-identity")
def AE(r,p,g):
    require(os.name=="nt","UNSUPPORTED_PLATFORM","C integrated F/G location currently requires Windows")
    return verify(r,p,locate(r,g["session_id"]))
def TrLog(r,task,phase,status,code,start):
    event=dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="EC" if status=="success" else "ERROR",
        plugin="C",task_id=task,ec_id=r["operation"],phase=phase,status=status,code=code,account=getpass.getuser(),ip=None,
        request_id=r["request_id"],trace_id=r["trace_id"],duration_ms=round((time.perf_counter()-start)*1000,3))
    call("MainCore","log.append",{"events":[event]},r["trace_id"])
def run(r,task,cp,vu,ae,trlog):
    start=time.perf_counter();phase="CP"
    try:
        p=cp(r);phase="VU";g=vu(r);phase="AE";out=ae(r,p,g);phase="FINAL_VU";vu(r,g)
    except Fault as e:
        try:trlog(r,task,phase,"error",e.code,start)
        except Fault:pass
        if e.detail is not None:raise
        d=envelope(e.code,r);d["location"].update(task=task,phase=phase,precision="task")
        raise Fault(e.code,str(e),d) from e
    trlog(r,task,"COMPLETE","success","OK",start)
    # A policy change during logging must not publish stale location as current.
    vu(r,g)
    return out
