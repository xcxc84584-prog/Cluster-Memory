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

def dispatch_managed(p,doc,normalized,request_id,fence):
    from plugins.D.tasks.D_T002 import execute_managed as d
    from plugins.E.tasks.E_T002 import execute_managed as e
    validate(p)
    require(normalized==command(p,request_id),"HASH_MISMATCH","Managed A command binding")
    return {"D":d,"E":e}[p["plugin"]](p,doc,fence)

def dispatch_instance(p,doc,normalized,request_id,fence):
    from linker.de_instance_wire import validate as check
    from plugins.D.tasks.D_T003 import execute as d
    from plugins.E.tasks.E_T003 import execute as e
    check(p)
    require(normalized==command(p,request_id),"HASH_MISMATCH","Managed A instance command binding")
    return {"D":d,"E":e}[p["plugin"]](p,doc,fence)

def dispatch_retrieval(p,doc,version,normalized,request_id,fence):
    from plugins.D.tasks.D_T004 import execute as d
    from plugins.E.tasks.E_T004 import execute as e
    require(normalized==command(p,request_id),"HASH_MISMATCH","Managed retrieval command binding")
    return {"D":d,"E":e}[p["plugin"]](p,doc,version,fence)

def classify_survivors(plugin,anchor,current,ranges,*,key=False):
    from plugins.D.tasks.D_T004 import validate_survivors as d
    from plugins.E.tasks.E_T004 import validate_survivors as e
    return {"D":d,"E":e}[plugin](anchor,current,ranges,key=key)

def dispatch_maintenance(p,old,verified,normalized,request_id,fence):
    from plugins.D.tasks.D_T005 import execute as d
    from plugins.E.tasks.E_T005 import execute as e
    require(normalized==command(p,request_id),"HASH_MISMATCH","Maintenance command binding")
    return {"D":d,"E":e}[p["plugin"]](p,old,verified,fence)

def dispatch_maintenance_recovery(p,doc,plan_digest,normalized,request_id,fence):
    from plugins.D.tasks.D_T005 import recovery as d
    from plugins.E.tasks.E_T005 import recovery as e
    require(normalized==command(p,request_id),"HASH_MISMATCH","Maintenance recovery command binding")
    return {"D":d,"E":e}[p["plugin"]](p,doc,plan_digest,fence)

def dispatch_watch(p,doc,version,normalized,request_id,fence):
    from plugins.D.tasks.D_T006 import execute as d
    from plugins.E.tasks.E_T006 import execute as e
    require(normalized==command(p,request_id),"HASH_MISMATCH","Watch command binding")
    return {"D":d,"E":e}[p["plugin"]](p,doc,version,fence)
