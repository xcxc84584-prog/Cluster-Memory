"""B owner UI policy contract. No secret, session grant, or CLI policy mutation."""
import re
from common import require
from security_wire import canonical
CONTRACT="b-owner-policy/1"
TARGETS=("G","F","D","E","C","MainCore","*")
MAX_RULES=256
def hex_value(v,n):
    require(type(v) is str and re.fullmatch("[0-9a-f]{%d}"%n,v),"INVALID_REQUEST","Invalid hexadecimal field")
    return v
def permission(v):
    require(type(v) is str and 0<len(v)<=128,"INVALID_PERMISSION","Expected RWXD owner mode")
    a=h=0
    for part in v.split("+"):
        m=re.fullmatch("([01]{4})_(auto|allow)",part)
        require(m,"INVALID_PERMISSION","Owner rules require xxxx_auto or xxxx_allow")
        if m[2]=="auto":a|=int(m[1],2)
        else:h|=int(m[1],2)
    require(not a&h,"POLICY_CONFLICT","Owner permission modes overlap")
    return a,h
def rules(rows):
    require(type(rows) is list and len(rows)<=MAX_RULES,"INVALID_REQUEST","Invalid owner rule list")
    result=[];seen=set()
    for x in rows:
        require(type(x) is dict and set(x)=={"target","operation","permission"},"INVALID_REQUEST","Exact owner rule fields required")
        t,o=x["target"],x["operation"]
        require(type(t) is str and t in TARGETS and type(o) is str and (o=="*" or re.fullmatch("[a-z][a-z0-9_.-]{0,99}",o)),
                "INVALID_REQUEST","Invalid route selector")
        require((t,o) not in seen,"POLICY_CONFLICT","Duplicate route selector")
        seen.add((t,o));a,h=permission(x["permission"])
        result.append(dict(target=t,operation=o,permission="+".join(v for v in (f"{a:04b}_auto" if a else "",f"{h:04b}_allow" if h else "") if v) or "0000_auto"))
    return sorted(result,key=lambda x:(x["target"],x["operation"]))
def signed_body(p,action):
    require(type(p) is dict and set(p)==({"contract","state_id","expected_policy_version","action","signature"}|({"rules"} if action=="replace" else set())),
            "INVALID_REQUEST","Exact owner UI request fields required")
    require(p["contract"]==CONTRACT and p["action"]==action,"INVALID_REQUEST","Owner policy contract mismatch")
    hex_value(p["state_id"],32);hex_value(p["signature"],128)
    require(type(p["expected_policy_version"]) is int and 1<=p["expected_policy_version"]<2**53-1,"INVALID_REQUEST","Invalid policy version")
    if action=="replace":rules(p["rules"])
    return {k:v for k,v in p.items() if k!="signature"}
