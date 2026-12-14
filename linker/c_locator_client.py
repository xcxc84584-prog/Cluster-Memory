"""Exchange a single MainCore-issued F child through Linker."""
import json,subprocess,sys
from common import ROOT,call,require,Fault
from linker.error_contract import from_response
def locate(parent,sid):
    child=call("MainCore","auth.c.delegate",dict(session_id=sid,parent=parent),parent["trace_id"])["request"]
    try:
        p=subprocess.run([sys.executable,"-m","linker"],input=json.dumps(child),text=True,encoding="utf8",capture_output=True,cwd=ROOT,timeout=90)
        rep=json.loads(p.stdout)
    except (ValueError,OSError,subprocess.TimeoutExpired) as exc:raise Fault("LINKER_UNAVAILABLE","C delegated F request failed; do not replay automatically") from exc
    require(rep.get("request_id")==child["request_id"] and rep.get("trace_id")==child["trace_id"],"PROTOCOL_ERROR","C child response identity differs")
    if rep.get("status")!="success":
        code=rep.get("code","INTERNAL_ERROR")
        raise Fault(code,rep.get("message","F location failed"),from_response(code,rep.get("error"),child))
    return rep["result"]
