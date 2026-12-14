"""Internal opt-in declaration route registry; no direct plugin process endpoint."""
from common import require
from linker.de_metadata_wire import validate
from linker.de_abc_policy import command
from plugins.D.tasks.D_T002 import execute as tag
from plugins.E.tasks.E_T002 import execute as grammar

REGISTRY={"D":tag,"E":grammar}

def dispatch(p,scope,root,fence,normalized,request_id):
    validate(p)
    require(normalized==command(p,request_id),"HASH_MISMATCH","Normalized A command binding")
    task=REGISTRY.get(p["plugin"])
    require(task is not None,"TARGET_NOT_FOUND","DE route unavailable")
    return task(p,scope,root,fence)
