"""External grammar List inspection: one Task, exact scope, structural results only."""
import base64,hashlib,datetime,time
from common import call,require,Fault
from security_wire import canonical
from linker.de_live_wire import parent_payload,MAX_BYTES,MAX_REPLY,CV
from linker.de_file_wire import decode
from linker.de_live_client import child
def CP(r):return parent_payload(r["payload"])
def VU(r,grant=None):
    if grant is None:
        grant=call("MainCore","auth.validate",{"request":r},r["trace_id"])
        require(grant["rwxd"]=="1000","ACCESS_DENIED","Exact List R grant required")
    require(time.time()<grant["expires"],"SESSION_EXPIRED","List inspection lease expired")
    proof=call("MainCore","auth.check",dict(session_id=grant["session_id"],request_id=r["request_id"],trace_id=r["trace_id"],operation=r["operation"],rwxd="1000"),r["trace_id"])
    require(proof["tecc"]==grant["tecc"] and proof["policy_version"]==grant["policy_version"] and proof["rwxd"]=="1000","ACCESS_DENIED","List authority changed")
    return grant
def AE(r,p,g):
    sid=g["session_id"]
    binding=child(r,sid,"binding-before")
    require(binding["format_ref"]==p["format_ref"] and binding["coordinate_version"]==CV and binding["function_id"]=="utf8@1.0.0","VERSION_MISMATCH","Invalid F binding")
    if "expected_binding" in p:require(binding["binding_token"]==p["expected_binding"],"VERSION_MISMATCH","Pinned binding changed")
    src=child(r,sid,"source-before")
    require(src["storage_id"]==p["storage_id"] and src["format_ref"]==p["format_ref"] and type(src["size"]) is int and 0<=src["size"]<=MAX_BYTES,"PROTOCOL_ERROR","List source scope mismatch")
    try:raw=base64.b64decode(src.pop("data"),validate=True)
    except (ValueError,TypeError,KeyError) as e:raise Fault("PROTOCOL_ERROR","Invalid List payload") from e
    require(len(raw)==src["size"] and hashlib.sha256(raw).hexdigest()==src["sha256"],"INTEGRITY_ERROR","List payload hash mismatch")
    if "expected_sha256" in p:require(src["sha256"]==p["expected_sha256"],"REVISION_CHANGED","Pinned List hash changed")
    doc=decode(raw,"grammar")
    require(child(r,sid,"source-after")==src,"REVISION_CHANGED","List changed before publication")
    require(child(r,sid,"binding-after")==binding,"VERSION_MISMATCH","List binding changed before publication")
    VU(r,g)
    result=dict(source=src,binding=binding,document=doc,source_authorization="READ_VERIFIED",
                declaration_authorization="NOT_EVALUATED",target_identity="NOT_VERIFIED",actionable=False,mode="structural-inspection")
    require(len(canonical(result))<=MAX_REPLY,"RESOURCE_LIMIT","List reply exceeds control frame budget")
    return result
def TrLog(r,status,code,start):
    events=[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="PERFORMANCE" if status=="success" else "ERROR",
        plugin="E",task_id="E_T002",ec_id="list.inspect",request_id=r["request_id"],trace_id=r["trace_id"],
        status=status,code=code,duration_ms=round((time.perf_counter()-start)*1000,3),rwxd="1000")]
    call("MainCore","log.append",{"events":events},r["trace_id"])
def execute(r):
    start=time.perf_counter()
    try:p=CP(r);g=VU(r);out=AE(r,p,g)
    except Fault as e:
        try:TrLog(r,"error",e.code,start)
        except Fault:pass
        raise
    TrLog(r,"success","OK",start);return out
