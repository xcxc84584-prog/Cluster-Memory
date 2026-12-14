"""Shared fixture wire schema. No business logic or authority."""
import hashlib,json
from common import require
from linker.abc_wire import exact,revision,text_id,u64
MAX_SIZE=1<<40
MAX_EXTENTS=4096
MAX_BLOB=4<<20
MAX_STORE=64<<20
MAX_RECORDS=4096
def digest(v):
    return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()
def number(v):
    return int(u64(v))
def extent(e):
    exact(e,("origin","origin_offset","length","blob","blob_offset"))
    origin=number(e["origin"]); off=number(e["origin_offset"]); n=number(e["length"]); bo=number(e["blob_offset"])
    require(origin>0 and 0<n<=MAX_BLOB and off<=MAX_SIZE-n and bo<=MAX_BLOB-n,"INVALID_REQUEST","Invalid extent")
    return dict(origin=origin,origin_offset=off,length=n,blob=revision(e["blob"]),blob_offset=bo)
def manifest(m):
    exact(m,("S","F","V","I","P","valid","binding_token","parentV","operation_id","policy_root","root","index_root","origin_root","extents","size","digest"))
    for k in ("S","F","binding_token","operation_id"):text_id(m[k])
    for k in ("V","policy_root","root","index_root","origin_root","digest"):revision(m[k])
    if m["parentV"] is not None:revision(m["parentV"])
    number(m["I"]);number(m["P"])
    require(type(m["valid"]) is bool,"INVALID_REQUEST","Invalid validity")
    require(type(m["extents"]) is list and len(m["extents"])<=MAX_EXTENTS,"RESOURCE_LIMIT","Extent budget")
    require(0<=number(m["size"])<=MAX_SIZE,"RESOURCE_LIMIT","Logical size")
    for e in m["extents"]:extent(e)
    require(digest({k:v for k,v in m.items() if k!="digest"})==m["digest"],"HASH_MISMATCH","Manifest digest mismatch")
    return m
