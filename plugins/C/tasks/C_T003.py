"""Fixture single-splice plan for explicit byte-gap coordinate binding."""
from common import require
from linker.abc_wire import exact,location
from linker.managed_wire import number,digest
from ..native_bridge import Engine
def CP(p):
    exact(p,("command","anchor","current","old_extents","current_extents"))
    c=p["command"];a=p["anchor"];m=p["current"]
    require(c["operation"] in ("INSERT","UPDATE","DELETE"),"UNSUPPORTED_OPERATION","Fixture mutation only")
    require(c.get("coordinate_version")=="byte-gap/fixture" and c.get("binding_token")=="binary/fixture","UNSUPPORTED_TARGET","Fixture byte-gap binding required")
    require(c["target"]["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Explicit fixture range required")
    for x in (c["target"]["start"],c["target"]["end"]):
        require(x["S"]==m["S"]==a["S"] and x["F"]==m["F"]==a["F"] and x["V"]==a["V"] and number(x["L"])==1,"INVALID_REQUEST","Coordinate identity")
    require(c.get("expected_current_revision")==m["V"] and number(c.get("expected_iteration"))==m["I"],"VERSION_CONFLICT","Command CAS")
def VU(p):CP(p)
def AE(p):
    c=p["command"];m=p["current"];a=p["anchor"];code=int(location(c["location_code"]))
    x,y=(number(c["target"][k]["W"])-1 for k in ("start","end"))
    n=number(c["data_ref"]["bytes"]) if "data_ref" in c else 0
    if c["operation"]=="INSERT":
        require(x==y and n>0 and (code<2 or a["V"]==m["V"]),"UNSUPPORTED_TARGET","Historical gap affinity not implemented")
        require(x<=m["size"],"OUT_OF_BOUNDS","Insertion gap");start,end=x,y
    else:
        require(x<y and (c["operation"]=="DELETE" or n>0),"INVALID_REQUEST","Empty mutation")
        v=Engine().project(code,p["old_extents"],p["current_extents"],x,y,True)
        require(v["status"]=="OK" and len(v["ranges"])==1,"UNSUPPORTED_TARGET","Single surviving range required")
        start,end=v["ranges"][0]
    require(end<=m["size"],"OUT_OF_BOUNDS","Current footprint")
    edit=dict(S=m["S"],F=m["F"],operation_id=c["operation_id"],expected={k:m[k] for k in ("V","I","P")},p=start,d=end-start,bytes=n,blob=c["data_ref"]["sha256"] if n else None)
    return dict(edit=edit,command_digest=digest(c),location_code=c["location_code"])
def TrLog():return dict(task="C_T003",audit="NOT_CONNECTED")
def execute(p):
    VU(p);return dict(plan=AE(p),diagnostic=TrLog())
