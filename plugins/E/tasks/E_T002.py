"""E_T002: bounded declaration task, internal authorized Linker only."""
from common import require
from linker.de_metadata_wire import validate,PAGE_MAX
from ..index_store import IndexStore

def CP(p):
    require(p.get("plugin")=="E","ACCESS_DENIED","Task plugin mismatch")
    return validate(p)

def VU(p,fence):
    CP(p)
    fence()

def AE(p,scope,root,fence):
    store=IndexStore(root/"E-declarations.sqlite3",declaration_fence=fence)
    b=p["body"];action=p["action"]
    if action=="create":
        return store.declare(scope,b["operation_id"],b["id"],b["name"],b["description"])
    if action=="revise":
        return store.revise(scope,b["operation_id"],b["id"],b["expected"],b["description"])
    if action=="deactivate":
        return store.deactivate(scope,b["operation_id"],b["ref"],b["state"])
    return store.declaration_page(scope,b.get("after"),b.get("limit",PAGE_MAX))

def TrLog():
    return dict(task="E_T002",status="SUCCESS",vu="CHECKED")

def execute(p,scope,root,fence):
    VU(p,fence)
    result=AE(p,scope,root,fence)
    return dict(result=result,diagnostic=TrLog())
