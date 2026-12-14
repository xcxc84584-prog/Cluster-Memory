"""DE-01 structural wire schema, not a runtime permit."""
from common import require
from linker.abc_wire import exact,text_id,u64,revision
CONTRACT="de-index/1"
MAX_ELEMENTS=4096
def point(p):
    exact(p,("S","F","L","W","V"))
    return dict(S=text_id(p["S"]),F=text_id(p["F"]),L=u64(p["L"],1),W=u64(p["W"],1),V=revision(p["V"]))
def pos(p):return int(p["L"]),int(p["W"])
def element(x):
    require(type(x) is dict,"INVALID_REQUEST","Expected element")
    if x.get("kind")=="coordinate":
        exact(x,("kind","point"))
        return dict(kind="coordinate",point=point(x["point"]))
    exact(x,("kind","start","end"))
    require(x["kind"]=="coordinate_range","INVALID_REQUEST","Unknown element")
    a,b=point(x["start"]),point(x["end"])
    require(all(a[k]==b[k] for k in ("S","F","V")) and pos(a)<pos(b),"INVALID_REQUEST","Invalid range")
    return dict(kind="coordinate_range",start=a,end=b)
def declaration_ref(x):
    exact(x,("id","revision"))
    return dict(id=text_id(x["id"]),revision=u64(x["revision"],1))
def data_items(x):
    require(type(x) is list and 0<len(x)<=MAX_ELEMENTS,"INVALID_REQUEST","Invalid data count")
    out=[];seen=set()
    for item in x:
        exact(item,("id","element"))
        i=text_id(item["id"])
        require(i not in seen,"INVALID_REQUEST","Duplicate DataID")
        seen.add(i);out.append(dict(id=i,element=element(item["element"])))
    return out
def tag_instance(x):
    exact(x,("declaration","data"))
    return dict(declaration=declaration_ref(x["declaration"]),data=data_items(x["data"]))
def grammar_instance(x):
    exact(x,("key","data","describe"))
    key,data=element(x["key"]),data_items(x["data"])
    ds=x["describe"]
    require(type(ds) is list and 0<len(ds)<=MAX_ELEMENTS,"INVALID_REQUEST","Describe required in draft v1")
    ids={i["id"] for i in data};seen=set();result=[]
    for b in ds:
        exact(b,("target","declaration"))
        t=text_id(b["target"]);ref=declaration_ref(b["declaration"])
        require(t in ids,"INVALID_REQUEST","Unknown Describe DataID")
        k=(t,ref["id"],ref["revision"])
        require(k not in seen,"INVALID_REQUEST","Duplicate Describe binding")
        seen.add(k);result.append(dict(target=t,declaration=ref))
    return dict(key=key,data=data,describe=result)
def match(key,query,mode="EXACT"):
    k,q=element(key),element(query)
    require(mode in ("EXACT","CONTAINS","WITHIN","OVERLAP"),"INVALID_REQUEST","Unknown mode")
    if mode=="EXACT":return k==q
    def bounds(e):
        p=e["point"] if e["kind"]=="coordinate" else e["start"]
        return (p["S"],p["F"],p["V"]),pos(p),None if e["kind"]=="coordinate" else pos(e["end"])
    ki,a,b=bounds(k);qi,c,d=bounds(q)
    if ki!=qi:return False
    def contains(a,b,c,d):
        if b is None:return d is None and a==c
        if d is None:return a<=c<b
        return a<=c and d<=b
    if mode=="CONTAINS":return contains(a,b,c,d)
    if mode=="WITHIN":return contains(c,d,a,b)
    if b is None:return contains(c,d,a,b)
    if d is None:return contains(a,b,c,d)
    return max(a,c)<min(b,d)
