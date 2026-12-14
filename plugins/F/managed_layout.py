"""F fixture logical extent/index builder. No source or G database access."""
from common import require
from linker.abc_wire import exact,text_id,revision
from linker.managed_wire import extent,number,digest,MAX_EXTENTS,MAX_SIZE

def prepare(p):
    exact(p,("S","F","V","I","P","valid","binding_token","parentV","operation_id","policy_root","extents"))
    for k in ("S","F","binding_token","operation_id"):text_id(p[k])
    for k in ("V","policy_root"):revision(p[k])
    if p["parentV"] is not None:revision(p["parentV"])
    i=number(p["I"]); policy=number(p["P"])
    require(i<=2**53-1 and policy<=2**53-1,"RESOURCE_LIMIT","Fixture generation budget")
    require(type(p["valid"]) is bool,"INVALID_REQUEST","Invalid validity")
    require(type(p["extents"]) is list and len(p["extents"])<=MAX_EXTENTS,"RESOURCE_LIMIT","Extent budget")
    ext=[extent(x) for x in p["extents"]]; prefix=[]; origins=[]; total=0
    for e in ext:
        prefix.append(total)
        origins.append((e["origin"],e["origin_offset"],e["origin_offset"]+e["length"],total))
        total+=e["length"];require(total<=MAX_SIZE,"RESOURCE_LIMIT","Logical size")
    origins.sort()
    for a,b in zip(origins,origins[1:]):
        require(a[0]!=b[0] or a[2]<=b[1],"INVALID_REQUEST","Duplicate origin bytes")
    require(p["valid"] or not ext,"INVALID_REQUEST","Deleted resource contains extents")
    m=dict(p, I=i,P=policy,extents=ext,size=total,root=digest(ext),index_root=digest(prefix),origin_root=digest(origins))
    m["digest"]=digest(m)
    return m
