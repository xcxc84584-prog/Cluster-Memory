"""Staged task: structural only, not a runtime permit."""
from linker.rds_wire import spans
from plugins.RDS.interval_oracle import difference
def AE(p):
    from linker.abc_wire import exact
    exact(p,("query","history"))
    return [[str(a),str(b)] for a,b in difference(spans(p["query"]),spans(p["history"]))]
from common import require
def CP(p):
    require(type(p) is dict,"INVALID_REQUEST","Expected object")
def VU(p):
    CP(p)
    return "STRUCTURE_ONLY"
def TrLog(status):
    return dict(task="RDS_T001",status=status,executed=False,audit="NOT_CONNECTED")
def execute(p):
    VU(p)
    return dict(result=AE(p),executed=False,authorization="NOT_EVALUATED",diagnostic=TrLog("NORMALIZED"))
