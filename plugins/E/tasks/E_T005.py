"""E_T005: maintenance planning from private verified C survivor evidence."""
from common import require
from linker.de_instance_wire import validate
from plugins.de_maintenance_plan import plan
def CP(p):
    require(p.get("plugin")=="E" and p.get("action")=="instance.maintain","ACCESS_DENIED","Maintenance task mismatch")
    return validate(p)
def VU(p,fence):
    CP(p);fence()
def AE(old,verified):
    return plan("E",old,verified)
def TrLog():
    return dict(task="E_T005",status="SUCCESS",vu="CHECKED")
def execute(p,old,verified,fence):
    VU(p,fence);result=AE(old,verified);fence();return result
