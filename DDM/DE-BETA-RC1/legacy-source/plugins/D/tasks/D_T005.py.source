"""D_T005: maintenance planning from private verified C survivor evidence."""
from common import require
from linker.de_instance_wire import validate
from plugins.de_maintenance_plan import plan
def CP(p):
    require(p.get("plugin")=="D" and p.get("action")=="instance.maintain","ACCESS_DENIED","Maintenance task mismatch")
    return validate(p)
def VU(p,fence):
    CP(p);fence()
def AE(old,verified):
    return plan("D",old,verified)
def TrLog():
    return dict(task="D_T005",status="SUCCESS",vu="CHECKED")
def execute(p,old,verified,fence):
    VU(p,fence);result=AE(old,verified);fence();return result

def recovery(p,doc,plan_digest,fence):
    from plugins.de_declaration_state import State
    VU(p,fence)
    b=p["body"];st=State(doc);record=st.receipts.get(b["operation_id"])
    if record is None:return None
    prior,result=record
    require(prior==plan_digest and result==dict(id=b["id"],generation=int(b["expected"])+1),
            "OPERATION_CONFLICT","Repair receipt differs from recorded plan")
    fence()
    return dict(result,state="REPAIRED",recovered=True)
