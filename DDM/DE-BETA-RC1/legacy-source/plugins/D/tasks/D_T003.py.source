"""D_T003: private managed instance semantic transition, no physical I/O."""
from common import require
from linker.de_instance_wire import validate
from plugins.de_declaration_state import State

def CP(p):
    require(p.get("plugin")=="D","ACCESS_DENIED","Plugin mismatch")
    return validate(p)
def VU(p,fence):
    CP(p);fence()
def AE(p,doc):
    require(doc["plugin"]=="D","ACCESS_DENIED","Document plugin mismatch")
    return State(doc).apply(p["action"],p["body"])
def TrLog():
    return dict(task="D_T003",status="SUCCESS",vu="CHECKED")
def execute(p,doc,fence):
    VU(p,fence)
    result,changed=AE(p,doc)
    fence()
    return result,changed
