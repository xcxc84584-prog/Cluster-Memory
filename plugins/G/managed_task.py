"""G fixture Task, no production entry or raw path API."""
from common import require
from linker.abc_wire import exact
def CP(p):
    exact(p,("operation","payload"))
    require(p["operation"] in ("stage","inspect","commit","status","read"),"UNSUPPORTED_OPERATION","Unknown fixture operation")
    require(type(p["payload"]) is dict,"INVALID_REQUEST","Invalid payload")
def VU(p):
    CP(p);return "STRUCTURE_ONLY"
def AE(store,p):
    op=p["operation"];v=p["payload"]
    fields={"stage":("data","expected"),"inspect":("s","f","v"),"commit":("m","expected"),"status":("op",),"read":("s","f","v","offset","length")}
    exact(v,fields[op])
    return getattr(store,op)(**v)
def TrLog():return dict(task="G_MANAGED_T001",audit="NOT_CONNECTED")
def execute(store,p):
    VU(p);return dict(result=AE(store,p),diagnostic=TrLog())
