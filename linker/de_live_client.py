"""Linker-only child request exchange. Never exposes a session secret to D/E."""
import json,subprocess,sys
from common import ROOT,call,require,Fault
def child(parent,sid,step):
    req=call("MainCore","auth.de.delegate",dict(session_id=sid,parent=parent,step=step),parent["trace_id"])["request"]
    try:
        p=subprocess.run([sys.executable,"-m","linker"],input=json.dumps(req),text=True,encoding="utf-8",capture_output=True,cwd=ROOT,timeout=30)
        rep=json.loads(p.stdout)
    except (ValueError,OSError,subprocess.TimeoutExpired) as e:raise Fault("LINKER_UNAVAILABLE","List child failed; no automatic replay") from e
    require(rep.get("request_id")==req["request_id"] and rep.get("trace_id")==req["trace_id"],"PROTOCOL_ERROR","List child response mismatch")
    if rep.get("status")!="success":
        from linker.error_contract import from_response
        code=rep.get("code","INTERNAL_ERROR")
        raise Fault(code,rep.get("message","List child failed"),from_response(code,rep.get("error"),req))
    return rep["result"]
