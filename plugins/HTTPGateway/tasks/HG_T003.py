"""Safe envelope and English local HTTP diagnostics; never include request bodies."""
import json, datetime
import sys
import time
import uuid
from linker.error_contract import describe
def envelope(ok,data=None,code=None,trace=None,request_id=None):
    result={"ok":ok,"api_version":"1","request_id":request_id or uuid.uuid4().hex,"trace_id":trace or uuid.uuid4().hex}
    if ok: result["data"]=data
    else:
        info=describe(code)
        result.update(code=code,error={"code":code,"message":"Gateway request failed: "+code,"cause":info["reason"],"remediation":info["remediation"],"component":"HTTPGateway","task":None,"retryable":False})
    return result
def TrLog(route,status,start,trace=None,written=0,request_id=None):
    print(json.dumps({"type":"HTTP","timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat(),"ip":"127.0.0.1","bytes":written,"trace_id":trace,"request_id":request_id,"component":"HTTPGateway","route":route,"status":status,"duration_ms":round((time.monotonic()-start)*1000,3)}),file=sys.stderr)
