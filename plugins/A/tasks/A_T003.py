"""A constructs a normalized CRUD request from CLI fields."""
import base64,hashlib
from common import require
from linker.abc_wire import exact
from ..runtime import CP,VU,TrLog,run,normalized,payload_bytes
TASK="A_T003"
def AE(r,p):
    exact(p,("operation","operation_id","target"),("location_code","coordinate_version","binding_token","expected_current_revision","expected_iteration","data","data_id","encoding"))
    cmd={"contract_version":"abc-command/2",**{k:v for k,v in p.items() if k not in ("data","data_id","encoding")}}
    body={"command":cmd}
    if "data" in p:
        require("data_id" in p and "encoding" in p,"INVALID_REQUEST","Data requires ID and encoding")
        data=payload_bytes(r,TASK,p)
        cmd["data_ref"]=dict(id=p["data_id"],encoding=p["encoding"],bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
        body["data"]=base64.b64encode(data).decode("ascii")
    else:require("data_id" not in p and "encoding" not in p,"INVALID_REQUEST","Data options require payload")
    return normalized(r,TASK,body)
def execute(r):return run(r,TASK,CP,VU,AE,TrLog)
