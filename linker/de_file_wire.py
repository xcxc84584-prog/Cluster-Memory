"""Portable DE list contract. Local files are untrusted data, never permission or C proof."""
import json
from common import Fault,require
from linker.abc_wire import exact,text_id
from linker.de_wire import tag_instance,grammar_instance,declaration_ref,match
CONTRACT="de-local-list/1"
MAX_BYTES=8*1024*1024
MAX_INSTANCES=4096

def normalize(doc,kind):
    exact(doc,("contract","kind","items"))
    require(doc["contract"]==CONTRACT and kind in ("tag","grammar") and doc["kind"]==kind,"INVALID_REQUEST","List contract or kind mismatch")
    items=doc["items"]
    require(type(items) is list and len(items)<=MAX_INSTANCES,"RESOURCE_LIMIT","List size")
    out=[];seen=set()
    for item in items:
        exact(item,("id","body"))
        iid=text_id(item["id"])
        require(iid not in seen,"INVALID_REQUEST","Duplicate instance ID")
        seen.add(iid)
        body=(tag_instance if kind=="tag" else grammar_instance)(item["body"])
        out.append(dict(id=iid,body=body))
    return dict(contract=CONTRACT,kind=kind,items=out)

def refs(body,kind):
    return [body["declaration"]] if kind=="tag" else [x["declaration"] for x in body["describe"]]

def check_declarations(doc,lookup):
    """Trusted caller supplies lookup; no declaration is created from the file."""
    seen=set()
    for item in doc["items"]:
        for ref in refs(item["body"],doc["kind"]):
            key=(ref["id"],str(ref["revision"]))
            if key in seen:continue
            require(lookup(ref)=="ACTIVE","DECLARATION_INACTIVE","Declaration missing or inactive")
            seen.add(key)
    return doc

def encode(doc,kind):
    doc=normalize(doc,kind)
    raw=json.dumps(doc,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf8")
    require(len(raw)<=MAX_BYTES,"RESOURCE_LIMIT","List byte limit")
    return raw

def decode(raw,kind):
    require(type(raw) is bytes and len(raw)<=MAX_BYTES,"RESOURCE_LIMIT","List byte limit")
    def pairs(xs):
        out={}
        for k,v in xs:
            require(k not in out,"INVALID_REQUEST","Duplicate JSON field")
            out[k]=v
        return out
    def invalid(_):raise Fault("INVALID_REQUEST","Non-finite JSON")
    try:doc=json.loads(raw.decode("utf8"),object_pairs_hook=pairs,parse_constant=invalid)
    except (UnicodeError,ValueError,RecursionError) as e:raise Fault("INVALID_REQUEST","Invalid list JSON") from e
    return normalize(doc,kind)

def query(doc,key,mode="EXACT"):
    """Structural matches only; caller must obtain current authorized C results."""
    if doc["kind"]=="tag":
        key=declaration_ref(key)
        require(mode=="EXACT","INVALID_REQUEST","Tag requires exact declaration")
        return [i for i in doc["items"] if i["body"]["declaration"]==key]
    return [i for i in doc["items"] if match(i["body"]["key"],key,mode)]
