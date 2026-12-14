"""D/E pure maintenance plan derived exclusively from authorized survivor results."""
from copy import deepcopy
from common import require
from linker.managed_wire import digest
from linker.de_instance_wire import validate
from linker.de_wire import element

def plan(plugin,old,verified):
    require(old["id"]==verified["id"] and old["generation"]==verified["generation"],
            "GENERATION_CONFLICT","Maintenance result identity")
    body=deepcopy(old["body"]);reserved={x["id"] for x in body["data"]};out=[];mapping={}
    if plugin=="E":
        k=verified["key"]
        require(k["coverage"]=="COMPLETE" and len(k["elements"])==1,
                "MAPPING_QUARANTINED","Grammar key changed")
        body["key"]=element(k["elements"][0])
    require([x["id"] for x in body["data"]]==[x["id"] for x in verified["data"]],
            "HASH_MISMATCH","Maintenance DataID order")
    for item in verified["data"]:
        did=item["id"];mapping[did]=[]
        for j,e in enumerate(item["elements"]):
            eid=did if j==0 else "split-"+digest([did,j,e])
            require(j==0 or eid not in reserved,"MAPPING_QUARANTINED","Split DataID collision")
            reserved.add(eid);mapping[did].append(eid)
            out.append(dict(id=eid,element=element(e)))
    require(bool(out),"MAPPING_QUARANTINED","No verified survivors")
    body["data"]=out
    if plugin=="E":
        body["describe"]=[dict(target=x,declaration=d["declaration"]) for d in body["describe"] for x in mapping[d["target"]]]
    return body
