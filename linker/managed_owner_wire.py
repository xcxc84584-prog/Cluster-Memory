"""Signed owner management contract; no Agent policy-write interface."""
from common import require
from linker.abc_wire import exact,text_id,revision
from linker.b_policy_wire import hex_value,permission
from security_wire import mask
CONTRACT="managed-owner/1"
ACTIONS=("bootstrap","replace","inspect","inventory","adopt","gap")
def grant_rows(rows):
    require(type(rows) is list and len(rows)<=256,"RESOURCE_LIMIT","Managed grant limit")
    out=[];seen=set()
    for x in rows:
        exact(x,("S","F","environment_id","rwxd","can_create"))
        text_id(x["S"]);text_id(x["F"]);hex_value(x["environment_id"],64)
        require(type(x["can_create"]) is bool and type(x["rwxd"]) is str and len(x["rwxd"])==4 and set(x["rwxd"])<={"0","1"},"INVALID_PERMISSION","Invalid managed grant")
        n=mask(x["rwxd"]);require(n and not n&2 and (not x["can_create"] or n&4),"INVALID_PERMISSION","Managed grant requires CRUD rights; CREATE requires W")
        key=(x["S"],x["F"],x["environment_id"]);require(key not in seen,"POLICY_CONFLICT","Duplicate managed resource grant");seen.add(key);out.append(dict(x))
    return sorted(out,key=lambda x:(x["S"],x["F"],x["environment_id"]))
def body(p,action):
    require(action in ACTIONS,"UNSUPPORTED_OPERATION","Unknown managed owner action")
    keys={"contract","state_id","expected_policy_version","action","signature"}
    extra={"bootstrap":{"max_rwxd"},"replace":{"grants"},"inspect":set(),"inventory":{"S","F","after","limit"},
           "adopt":{"S","F","V","P","origin","start","end","permission"},"gap":{"S","F","V","P","position","permission"}}[action]
    exact(p,keys|extra)
    require(p["contract"]==CONTRACT and p["action"]==action,"INVALID_REQUEST","Managed owner contract mismatch")
    hex_value(p["state_id"],32);hex_value(p["signature"],128)
    require(type(p["expected_policy_version"]) is int and 1<=p["expected_policy_version"]<2**53-1,"INVALID_REQUEST","Invalid policy version")
    if action=="bootstrap":
        require(type(p["max_rwxd"]) is str and len(p["max_rwxd"])==4 and set(p["max_rwxd"])<={"0","1"},"INVALID_PERMISSION","Invalid ceiling")
    elif action=="replace":grant_rows(p["grants"])
    elif action in ("inventory","adopt","gap"):
        text_id(p["S"]);text_id(p["F"])
        def num(k,lo=0):require(type(p[k]) is int and lo<=p[k]<2**53,"INVALID_REQUEST","Invalid managed coordinate or version")
        if action=="inventory":
            num("after");num("limit",1);require(p["limit"]<=100,"RESOURCE_LIMIT","Inventory page limit")
        else:
            revision(p["V"]);num("P");permission(p["permission"])
            if action=="adopt":
                num("origin",1);num("start");num("end");require(p["start"]<p["end"],"OUT_OF_BOUNDS","Invalid origin interval")
            else:num("position")
    return {k:v for k,v in p.items() if k!="signature"}
