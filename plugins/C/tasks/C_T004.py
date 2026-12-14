"""Fixture READ projection: current surviving byte ranges, no payload access."""
from common import require
from linker.abc_wire import exact,location
from linker.managed_wire import number,digest
from ..native_bridge import Engine
def CP(p):
    exact(p,("command","anchor","current","old_extents","current_extents"))
    c,a,m=p["command"],p["anchor"],p["current"]
    require(c["operation"]=="READ" and c.get("coordinate_version")=="byte-gap/fixture" and c.get("binding_token")=="binary/fixture","UNSUPPORTED_TARGET","READ byte-gap binding required")
    require(c["target"]["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Range required")
    for x in (c["target"]["start"],c["target"]["end"]):
        require(x["S"]==m["S"]==a["S"] and x["F"]==m["F"]==a["F"] and x["V"]==a["V"] and number(x["L"])==1,"INVALID_REQUEST","Coordinate identity")
    require(c.get("expected_current_revision")==m["V"] and "expected_iteration" in c and number(c["expected_iteration"])==m["I"],"VERSION_CONFLICT","READ CAS")
def VU(p):CP(p)
def AE(p):
    c=p["command"];m=p["current"];x,y=(number(c["target"][k]["W"])-1 for k in ("start","end"))
    require(x<y,"INVALID_REQUEST","Empty READ")
    q=Engine().project(int(location(c["location_code"])),p["old_extents"],p["current_extents"],x,y,True)
    require(q["status"]=="OK" and bool(q["ranges"]),"RANGE_DELETED","No surviving range")
    ranges=[list(r) for r in q["ranges"]]
    require(sum(b-a for a,b in ranges)<=4<<20,"RESOURCE_LIMIT","READ fixture budget")
    return dict(S=m["S"],F=m["F"],V=m["V"],I=m["I"],P=m["P"],ranges=ranges,command_digest=digest(c),location_code=c["location_code"])
def TrLog():return dict(task="C_T004",audit="NOT_CONNECTED")
def execute(p):
    VU(p);return dict(plan=AE(p),diagnostic=TrLog())
