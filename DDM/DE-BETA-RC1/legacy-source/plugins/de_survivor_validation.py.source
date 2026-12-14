"""D3/E3 pure read-time validation of authorized C PRECISE_SURVIVORS results."""
from common import require
from linker.de_wire import element
from linker.abc_wire import revision

def classify(anchor,current,ranges,*,key=False):
    e=element(anchor);require(e["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Range required")
    a,b=e["start"],e["end"];v=revision(current["V"])
    require((a["S"],a["F"])==(current["S"],current["F"]),"HASH_MISMATCH","Source identity")
    n=int(b["W"])-int(a["W"])
    require(type(ranges) is list and 0<len(ranges)<=64,"MAPPING_QUARANTINED","Unresolved source ranges")
    result=[];total=0;last=0
    for r in ranges:
        require(type(r) is list and len(r)==2 and all(type(x) is int for x in r),"MAPPING_QUARANTINED","Unresolved range shape")
        x,y=r
        require(last<=x<y<=current["size"],"MAPPING_QUARANTINED","Unresolved source geometry")
        total+=y-x;last=y
        def p(w):return dict(S=a["S"],F=a["F"],L=1,W=w,V=v)
        result.append(dict(kind="coordinate_range",start=p(x+1),end=p(y+1)))
    require(0<total<=n,"MAPPING_QUARANTINED","Unresolved source coverage")
    if v==a["V"]:
        require(ranges==[[int(a["W"])-1,int(b["W"])-1]],"MAPPING_QUARANTINED","Same-version geometry changed")
    if key:require(total==n and len(result)==1,"MAPPING_QUARANTINED","Grammar key identity changed")
    coverage="COMPLETE" if total==n else "PARTIAL"
    return dict(coverage=coverage,state="KEEP" if result==[e] else "REPROJECTED",
                elements=result,bytes=total)
