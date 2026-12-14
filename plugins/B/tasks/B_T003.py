"""Pure RWXD permission evaluator and conservative composition; no permits."""
import re
from common import require
from linker.abc_wire import exact
REQUIRED={"READ":8,"CREATE":4,"INSERT":4,"DELETE":1,"UPDATE":5,"EXECUTE":2}
def parse(v):
    require(type(v) is str and 0<len(v)<=128,"INVALID_PERMISSION","Invalid permission")
    a=h=0
    cs=v.split("+"); require(len(cs)<=8,"INVALID_PERMISSION","Too many clauses")
    for c in cs:
        m=re.fullmatch(r"([01]{4})_(auto|allow)",c)
        require(m is not None,"INVALID_PERMISSION","Invalid clause")
        if m[2]=="auto": a|=int(m[1],2)
        else: h|=int(m[1],2)
    require(not a&h,"POLICY_CONFLICT","Overlapping modes")
    return a,h
def canonical(a,h):
    return "+".join(x for x in (f"{a:04b}_auto" if a else "",f"{h:04b}_allow" if h else "") if x) or "0000_allow"
def mask(v):
    require(type(v) is str and re.fullmatch(r"[01]{4}",v) is not None,"INVALID_PERMISSION","Invalid RWXD")
    return int(v,2)
def CP(p):
    exact(p,("general","absolute_rules","location_code","required_mask","ceiling_mask"))
    parse(p["general"]); mask(p["required_mask"]); mask(p["ceiling_mask"])
    require(p["location_code"]=="11","INVALID_LOCATION_CODE","Whitelist projection requires 11")
    rules=p["absolute_rules"]
    require(type(rules) is list and len(rules)<=256,"RESOURCE_LIMIT","Invalid rule list")
    for r in rules: parse(r)
def VU(p):
    CP(p)
    return "STRUCTURE_ONLY"
def AE(p):
    rules=p["absolute_rules"]
    if not rules: a,h=parse(p["general"])
    else:
        a=15; available=15; any_allow=0
        for rule in rules:
            ra,rh=parse(rule); a&=ra; available&=ra|rh; any_allow|=rh
        h=available&any_allow; a&=available
    ceiling=mask(p["ceiling_mask"]); r=mask(p["required_mask"])
    a&=ceiling; h&=ceiling
    missing=r&~(a|h)&15; pending=r&h
    return dict(decision="DENIED" if missing else "PENDING" if pending else "ELIGIBLE",
                required_mask=f"{r:04b}",missing_mask=f"{missing:04b}",pending_mask=f"{pending:04b}",
                effective_permission=canonical(a,h),permit_issued=False,executed=False)
def TrLog():
    return dict(task="B_T003",audit="NOT_CONNECTED",executed=False)
def execute(p):
    VU(p)
    return dict(AE(p),diagnostic=TrLog())
