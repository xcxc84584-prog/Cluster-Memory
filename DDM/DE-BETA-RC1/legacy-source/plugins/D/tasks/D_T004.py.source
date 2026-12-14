"""D_T004: retrieval selection and read-time survivor validation, no storage I/O."""
from common import require
from linker.de_instance_wire import validate
from plugins.de_retrieval_state import select
from plugins.de_survivor_validation import classify

def CP(p):
    require(p.get("plugin")=="D" and p.get("action")=="instance.query","ACCESS_DENIED","Retrieval task mismatch")
    return validate(p)
def VU(p,fence):
    CP(p);fence()
def AE(p,doc,version):
    require(doc["plugin"]=="D","ACCESS_DENIED","Document plugin mismatch")
    return select(p,doc,version)
def TrLog():
    return dict(task="D_T004",status="SUCCESS",vu="CHECKED")
def execute(p,doc,version,fence):
    VU(p,fence)
    result=AE(p,doc,version)
    fence()
    return result
def validate_survivors(anchor,current,ranges,*,key=False):
    require(not key or "D"=="E","INVALID_REQUEST","Key validation is Grammar only")
    return classify(anchor,current,ranges,key=key)
