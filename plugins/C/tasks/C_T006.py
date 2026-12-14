"""Compact current/direct range planner, trusted G snapshot summary only.
No historical PRECISE projection or authorization; not a live route.
"""
from common import require
from linker.abc_wire import exact,location
from linker.managed_wire import number,digest,MAX_SIZE
from . import C_T003,C_T004,C_T005
def CP(p):
    exact(p,("command","anchor","current"))
    c,a,m=p["command"],p["anchor"],p["current"]
    code=int(location(c["location_code"]))
    require(code<2 or (a["V"]==m["V"] and a["root"]==m["root"] and a["size"]==m["size"]),"MAPPING_UNAVAILABLE","Historical projection required")
    require(type(m["size"]) is int and 0<=m["size"]<=MAX_SIZE,"OUT_OF_BOUNDS","Snapshot size")
    ctx=dict(p,old_extents=[],current_extents=[])
    if c["operation"]=="READ":C_T004.CP(ctx)
    elif c["operation"]=="DELETE" and code==3:C_T005.CP(ctx)
    else:C_T003.CP(ctx)
def AE(p):
    c,m=p["command"],p["current"];op=c["operation"];code=c["location_code"]
    a,b=(number(c["target"][k]["W"])-1 for k in ("start","end"))
    require(0<=a<=b<=m["size"],"OUT_OF_BOUNDS","Compact range")
    if op=="READ":
        require(a<b,"INVALID_REQUEST","Empty READ");require(b-a<=4<<20,"RESOURCE_LIMIT","READ fixture budget")
        return dict(S=m["S"],F=m["F"],V=m["V"],I=m["I"],P=m["P"],ranges=[[a,b]],command_digest=digest(c),location_code=code)
    n=number(c["data_ref"]["bytes"]) if "data_ref" in c else 0
    require((a==b and n>0) if op=="INSERT" else (a<b and (op=="DELETE" or n>0)),"INVALID_REQUEST","Mutation geometry")
    e=dict(S=m["S"],F=m["F"],operation_id=c["operation_id"],expected={k:m[k] for k in ("V","I","P")},p=a,d=b-a,bytes=n,blob=c["data_ref"]["sha256"] if n else None)
    if op=="DELETE" and code=="11":e["ranges"]=[[a,b]]
    return dict(edit=e,command_digest=digest(c),location_code=code)
def execute(p):
    CP(p);return dict(plan=AE(p),diagnostic=dict(task="C_T006",audit="FIXTURE_ONLY"))
