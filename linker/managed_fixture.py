"""Offline integration harness only. Not registered in live Linker.
Fixture control-plane only: no blob payload transfer, no real authorization.
"""
import json,subprocess,sys
from common import ROOT,Fault,require,request
from linker.managed_wire import MAX_EXTENTS
from linker.abc_wire import MAX_FRAME

F_WORKER="""import json,sys
from common import reply,emit,validate_req
from plugins.F.managed_task import execute
r=validate_req(json.load(sys.stdin))
emit(reply(r,lambda:execute(r['payload'])))
"""
G_WORKER="""import json,sys
from common import reply,emit,validate_req
from plugins.G.managed_store import Store
from plugins.G.managed_task import execute
r=validate_req(json.load(sys.stdin))
emit(reply(r,lambda:execute(Store(sys.argv[1]),r['payload'])))
"""
def fixture_call(target,operation,payload,root=None,trace=None):
    require((target=="F" and operation=="fixture.prepare") or
            (target=="G" and operation in ("commit","inspect","status") and root is not None),
            "UNSUPPORTED_OPERATION","Offline metadata operations only")
    body=payload if target=="F" else {"operation":operation,"payload":payload}
    r=request(target,operation,body,trace)
    raw=json.dumps(r,ensure_ascii=True,separators=(",",":")).encode("ascii")
    require(len(raw)<=MAX_FRAME,"RESOURCE_LIMIT","Fixture control frame too large")
    args=[sys.executable,"-c",F_WORKER if target=="F" else G_WORKER]
    if target=="G":args.append(str(root))
    try:
        proc=subprocess.run(args,input=raw,capture_output=True,cwd=ROOT,timeout=30)
        require(proc.returncode==0 and len(proc.stdout)<=MAX_FRAME,"LINKER_UNAVAILABLE","Fixture worker failed")
        rep=json.loads(proc.stdout)
    except (OSError,ValueError,subprocess.TimeoutExpired) as e:
        raise Fault("LINKER_UNAVAILABLE","Fixture worker failed") from e
    require(rep.get("request_id")==r["request_id"] and rep.get("trace_id")==r["trace_id"],"PROTOCOL_ERROR","Fixture reply mismatch")
    if rep.get("status")!="success":raise Fault(rep.get("code","INTERNAL_ERROR"),rep.get("message","Fixture rejected"))
    return rep["result"]
