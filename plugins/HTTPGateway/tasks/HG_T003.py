"""Safe envelope and English local HTTP diagnostics; never include request bodies."""
import json
import sys
import time
import uuid
def envelope(ok,data=None,code=None,trace=None):
    result={"ok":ok,"api_version":"1","request_id":uuid.uuid4().hex,"trace_id":trace or uuid.uuid4().hex}
    if ok: result["data"]=data
    else: result.update(code=code,error={"code":code,"message":"Gateway request failed: "+code,"component":"HTTPGateway","task":None,"retryable":False})
    return result
def TrLog(route,status,start,trace=None):
    print(json.dumps({"type":"HTTP","trace_id":trace,"component":"HTTPGateway","route":route,"status":status,"duration_ms":round((time.monotonic()-start)*1000,3)}),file=sys.stderr)
