"""Versioned private environment index contract. Coordinates are candidates."""
from common import require
from linker.abc_wire import exact,text_id
from linker.de_wire import tag_instance,grammar_instance,element,declaration_ref
from security_wire import canonical
OPS={"declare":4,"revise":5,"retire":1,"declarations":8,"put":4,"update":5,"delete":1,"get":8,"query":8,"retrieve":8}
def positive(v):
    require(type(v) is int and 1<=v<2**53,"INVALID_REQUEST","Expected positive safe version");return v
def validate(plugin,op,p):
    require(plugin in ("D","E") and op in OPS,"UNSUPPORTED_OPERATION","Unknown index operation")
    require(type(p) is dict,"INVALID_REQUEST","Index request must be an object")
    if "view" in p:
        view=p["view"]
        require(all(type(x) is str and len(x)<=4096 for x in p.values()),"INVALID_REQUEST","Expected bounded strings")
        if op=="declarations" and view=="page":
            require(set(p)<={"view","schema","keyword","agent_id","time_type","start","end","sort","limit","cursor","snapshot_id"}
                    and p.get("schema")=="ui-list-page/1" and p.get("limit")=="25"
                    and p.get("sort") in ("created-desc","created-asc","count-desc","count-asc")
                    and p.get("time_type") in ("created","updated","retrieved")
                    and p.get("cursor","0").isascii() and p.get("cursor","0").isdigit()
                    and len(p.get("cursor","0"))<=3 and bool(p.get("snapshot_id"))==("cursor" in p),
                    "INVALID_REQUEST","Invalid list request")
        else:
            require((op,view) in (("declarations","detail"),("retrieve","preview")),"INVALID_REQUEST","Unknown projection")
            fields=("view","snapshot_id","id","version")
            if view=="detail" and "source_cursor" in p:
                cursor=p["source_cursor"]
                require(cursor.isascii() and cursor.isdigit() and len(cursor)<=6
                        and str(int(cursor))==cursor,"INVALID_REQUEST","Invalid source cursor")
                fields+=("source_cursor",)
            exact(p,fields+(("source_id","source_version") if view=="preview" else ()))
            require(len(p["snapshot_id"])==129,"INVALID_REQUEST","Snapshot required")
            text_id(p["id"])
        return p
    if op=="retrieve":
        q=validate(plugin,"query",p)
        require(q["limit"]<=4,"RESOURCE_LIMIT","Retrieval page limit is 1..4")
        return q
    fields={
        "declare":("operation_id","id","name","description"),
        "revise":("operation_id","id","expected_revision","description"),
        "retire":("operation_id","id","expected_revision"),
        "declarations":("after","limit"),
        "put":("operation_id","id","body"),
        "update":("operation_id","id","expected_generation","body"),
        "delete":("operation_id","id","expected_generation"),
        "get":("id",),
        "query":("declaration","after","limit") if plugin=="D" else ("key","mode","after","limit")
    }[op]
    exact(p,fields)
    q=dict(p)
    for k in ("id","operation_id","name"):
        if k in p:text_id(p[k])
    for k in ("expected_revision","expected_generation"):
        if k in p:positive(p[k])
    if "description" in p:require(type(p["description"]) is str and len(p["description"])<=4096,"RESOURCE_LIMIT","Description limit")
    if "body" in p:
        q["body"]=(tag_instance if plugin=="D" else grammar_instance)(p["body"])
        require(len(canonical(q["body"]))<=16384,"RESOURCE_LIMIT","Index record exceeds 16 KiB")
    if "declaration" in p:q["declaration"]=declaration_ref(p["declaration"]);positive(int(q["declaration"]["revision"]))
    if "key" in p:
        q["key"]=element(p["key"])
        require(p["mode"] in ("EXACT","CONTAINS","WITHIN","OVERLAP"),"INVALID_REQUEST","Unknown grammar match mode")
    if "after" in p:
        require(type(p["after"]) is str and len(p["after"])<=256,"INVALID_REQUEST","Invalid page cursor")
        require(type(p["limit"]) is int and 1<=p["limit"]<=32,"RESOURCE_LIMIT","Index page limit is 1..32")
    return q
def refs(plugin,body):
    rs=[body["declaration"]] if plugin=="D" else [v["declaration"] for v in body["describe"]]
    return sorted({(x["id"],positive(int(x["revision"]))) for x in rs})
