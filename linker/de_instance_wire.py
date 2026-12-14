"""Bounded managed Instance CRUD wire; no coordinates are authority."""
from common import require
from linker.abc_wire import exact,text_id,u64
from linker.de_wire import tag_instance,grammar_instance
from security_wire import canonical
ROUTES={"instance.create":4,"instance.get":8,"instance.update":5,"instance.delete":1}
MAX_TARGETS=8
MAX_BYTES=1<<20
MAX_INSTANCES=4096
def elements(plugin,body):
    return ([body["key"]] if plugin=="E" else [])+[x["element"] for x in body["data"]]
def refs(plugin,body):
    return [body["declaration"]] if plugin=="D" else [x["declaration"] for x in body["describe"]]
def validate(p):
    exact(p,("plugin","scope","action","body"))
    require(p["plugin"] in ("D","E"),"INVALID_REQUEST","DE plugin")
    text_id(p["scope"]);a=p["action"];b=p["body"]
    require(type(a) is str and a in ROUTES,"UNSUPPORTED_OPERATION","Instance CRUD only")
    fields={"instance.create":("id","operation_id","instance"),"instance.get":("id",),
            "instance.update":("id","operation_id","expected","instance"),"instance.delete":("id","operation_id","expected")}
    exact(b,fields[a]);text_id(b["id"])
    if a!="instance.get":text_id(b["operation_id"])
    if a in ("instance.update","instance.delete"):
        require(int(u64(b["expected"],1))<2**53,"INVALID_REQUEST","Instance generation")
    if "instance" in b:
        body=(tag_instance if p["plugin"]=="D" else grammar_instance)(b["instance"])
        es=elements(p["plugin"],body)
        require(len(es)<=MAX_TARGETS,"RESOURCE_LIMIT","Instance target budget")
        # v1 only explicit owner-registered byte-gap ranges, not Word points.
        total=0
        for e in es:
            require(e["kind"]=="coordinate_range" and int(e["start"]["L"])==int(e["end"]["L"])==1,
                    "UNSUPPORTED_TARGET","Managed byte-gap range required")
            total+=int(e["end"]["W"])-int(e["start"]["W"])
        require(0<total<=MAX_BYTES and len(canonical(b))<=65536,"RESOURCE_LIMIT","Instance payload budget")
        require(all(int(x["revision"])<2**53 for x in refs(p["plugin"],body)),"INVALID_REQUEST","Declaration revision")
    return ROUTES[a]
