"""RDS-01 span schema, structural only. Resolve via C before use."""
from common import require
from linker.abc_wire import exact,text_id,u64,revision
CONTRACT="rds-span/1"
MAX_SPANS=4096
def spans(values):
    require(type(values) is list and len(values)<=MAX_SPANS,"RESOURCE_LIMIT","Invalid span count")
    out=[]
    for item in values:
        require(type(item) is list and len(item)==2,"INVALID_REQUEST","Expected span")
        a,b=map(int,(u64(item[0]),u64(item[1])))
        require(a<b,"INVALID_REQUEST","Invalid half-open span")
        out.append((a,b))
    return out
def partition(x):
    exact(x,("kind","storage","resource","binding","version","scope"))
    require(x["kind"] in ("coordinate","text"),"INVALID_REQUEST","Unsupported domain")
    return (x["kind"],text_id(x["storage"]),text_id(x["resource"]),text_id(x["binding"]),revision(x["version"]),text_id(x["scope"]))
