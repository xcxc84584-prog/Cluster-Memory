"""Bounded managed Instance CRUD wire; no coordinates are authority."""
from common import require
from linker.abc_wire import exact,text_id,u64,revision
from linker.de_wire import tag_instance,grammar_instance,element,declaration_ref
from security_wire import canonical
ROUTES={"instance.create":4,"instance.get":8,"instance.update":5,"instance.delete":1,"instance.query":8,"instance.maintain":5}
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
    from linker.de_watch_wire import ACTIONS as WATCH_ACTIONS,validate as watch_validate
    if a in WATCH_ACTIONS:return watch_validate(a,b)
    from linker.de_dfcs_wire import ACTIONS as DFCS_ACTIONS,validate as flow_validate
    if a in DFCS_ACTIONS:
        need=flow_validate(a,b)
        if a=="instance.dfcs.submit":
            validate(dict(plugin=p["plugin"],scope=p["scope"],**b["request"]))
        return need
    from linker.rds_session_wire import ACTIONS,control,token
    if a in ACTIONS:return control(a,b)
    require(type(a) is str and a in ROUTES,"UNSUPPORTED_OPERATION","Instance CRUD only")
    if a=="instance.query":
        exact(b,("key",),("mode","limit","cursor","rds_session"))
        if "rds_session" in b:token(b["rds_session"])
        mode=b.get("mode","EXACT");limit=b.get("limit",2)
        require(type(limit) is int and 1<=limit<=4,"RESOURCE_LIMIT","Retrieval page limit")
        if p["plugin"]=="D":
            ref=declaration_ref(b["key"])
            require(int(ref["revision"])<2**53 and mode=="EXACT","INVALID_REQUEST","Tag requires exact declaration")
        else:
            e=element(b["key"])
            require(e["kind"]=="coordinate_range" and int(e["start"]["L"])==int(e["end"]["L"])==1,"UNSUPPORTED_TARGET","Grammar query byte-gap range")
            require(mode in ("EXACT","CONTAINS","WITHIN","OVERLAP"),"INVALID_REQUEST","Grammar match mode")
            require(int(e["end"]["W"])-int(e["start"]["W"])<=MAX_BYTES,"RESOURCE_LIMIT","Query range budget")
        if b.get("cursor") is not None:
            cur=b["cursor"];exact(cur,("after","V","query"));text_id(cur["after"]);revision(cur["V"]);revision(cur["query"])
        return ROUTES[a]
    fields={"instance.create":("id","operation_id","instance"),"instance.get":("id",),
            "instance.update":("id","operation_id","expected","instance"),"instance.delete":("id","operation_id","expected"),"instance.maintain":("id","operation_id","expected")}
    exact(b,fields[a]);text_id(b["id"])
    if a!="instance.get":text_id(b["operation_id"])
    if a in ("instance.update","instance.delete","instance.maintain"):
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
