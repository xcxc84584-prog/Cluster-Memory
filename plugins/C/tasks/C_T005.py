"""C multi-span DELETE plan; no mutation or authorization."""
from common import require
from linker.abc_wire import exact,location
from linker.managed_wire import number,digest
from linker.abc_multi_wire import ranges
from ..native_bridge import Engine
def CP(p):
    exact(p,("command","anchor","current","old_extents","current_extents"))
    c,a,m=p["command"],p["anchor"],p["current"]
    require(c["operation"]=="DELETE" and c.get("location_code")=="11","UNSUPPORTED_OPERATION","Multi-span DELETE requires 11")
    require(c.get("coordinate_version")=="byte-gap/fixture" and c.get("binding_token")=="binary/fixture","UNSUPPORTED_TARGET","Fixture binding")
    require(c["target"]["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Range required")
    for x in (c["target"]["start"],c["target"]["end"]):
        require(x["S"]==a["S"]==m["S"] and x["F"]==a["F"]==m["F"] and x["V"]==a["V"] and number(x["L"])==1,"INVALID_REQUEST","Coordinate identity")
    require(c.get("expected_current_revision")==m["V"] and "expected_iteration" in c and number(c["expected_iteration"])==m["I"],"VERSION_CONFLICT","CAS")
def VU(p):CP(p)
def AE(p):
    c,m=p["command"],p["current"];a,b=(number(c["target"][k]["W"])-1 for k in ("start","end"))
    require(a<b,"INVALID_REQUEST","Empty DELETE")
    q=Engine().project(3,p["old_extents"],p["current_extents"],a,b,True)
    require(q["status"]=="OK","RANGE_DELETED","No surviving bytes")
    rr=[list(x) for x in q["ranges"]];validated=ranges(rr,m["size"])
    edit=dict(S=m["S"],F=m["F"],operation_id=c["operation_id"],expected={k:m[k] for k in ("V","I","P")},
              p=validated[0][0],d=sum(b-a for a,b in validated),bytes=0,blob=None,ranges=rr)
    return dict(edit=edit,command_digest=digest(c),location_code="11")
def TrLog():return dict(task="C_T005",audit="NOT_CONNECTED")
def execute(p):
    VU(p);return dict(plan=AE(p),diagnostic=TrLog())
