"""One scheduled maintenance task: CP, VU, AE and TrLog."""
from common import require
from ..runtime import run,vu,trlog
from .. import maintenance_state

def CP(p):
    require(type(p) is dict and not p,"INVALID_REQUEST","Maintenance tick takes no parameters")
    return p
def VU(c,p,need,diagnostic):
    require(c.policy.get("maintenance_enabled") is True,"FEATURE_DISABLED","Owner maintenance not enabled")
    return vu(c,p,need,diagnostic)
def AE(c,p):
    return maintenance_state.tick(c,lambda:VU(c,p,6,False))
def TrLog(c,typ,task,**fields):return trlog(c,typ,task,**fields)
def execute(c,p):return run(c,"GMAINT_T001",p,AE,CP,VU,TrLog,6,False)
