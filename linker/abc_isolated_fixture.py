"""Offline bounded one-shot ABC control transport. Not OS sandbox or authenticated MainCore."""
import json,subprocess,sys,uuid
from common import ROOT,Fault,require,request
from linker.abc_wire import MAX_FRAME,decode,exact
ALLOWED={("A","command.normalize"),("B","footprint.evaluate"),("C","mutation.plan"),("C","read.plan"),("C","delete.multi.plan")}
def call(target,op,payload,trace=None):
    require((target,op) in ALLOWED,"UNSUPPORTED_OPERATION","Fixture route not allowed")
    r=request(target,op,payload,trace or uuid.uuid4().hex)
    raw=json.dumps(r,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")
    require(len(raw)<=MAX_FRAME,"RESOURCE_LIMIT","Control frame too large")
    try:
        q=subprocess.run([sys.executable,"-I","-c",
            "import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module('linker.abc_worker_fixture',run_name='__main__')",
            str(ROOT),target],input=raw,capture_output=True,cwd=ROOT,timeout=30)
    except (OSError,subprocess.TimeoutExpired) as e:raise Fault("LINKER_UNAVAILABLE","Worker unavailable") from e
    require(q.returncode==0 and len(q.stdout)<=MAX_FRAME,"LINKER_UNAVAILABLE","Worker response unavailable")
    rep=decode(q.stdout)
    require(rep.get("protocol")=="linker/1" and rep.get("request_id")==r["request_id"] and rep.get("trace_id")==r["trace_id"],"PROTOCOL_ERROR","Response correlation")
    if rep.get("status")=="error":
        exact(rep,("protocol","request_id","trace_id","status","code","message"))
        raise Fault(rep["code"],rep["message"])
    exact(rep,("protocol","request_id","trace_id","status","code","result"))
    require(rep["status"]=="success" and rep["code"]=="OK" and type(rep["result"]) is dict,"PROTOCOL_ERROR","Invalid response")
    return rep["result"]
