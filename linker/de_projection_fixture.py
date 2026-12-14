"""DE-04 isolated Linker adapter for C's existing native byte-gap fixture.
Not a live route, authorization proof or general text-format locator.
"""
from common import Fault, require
from linker.de_wire import element
from linker.abc_wire import revision
from plugins.C.native_bridge import Engine

def project(target, context):
    """context is injected by an isolated fixture, not an Agent command."""
    target=element(target)
    point=target["kind"]=="coordinate"
    a=target["point"] if point else target["start"]
    b=a if point else target["end"]
    if context is None or context.get("complete") is not True:
        return {"state":"UNKNOWN","reason":"MAPPING_UNAVAILABLE"}
    try:
        require(context["binding"]=="binary/fixture" and context["coordinate_version"]=="byte-gap/fixture","UNSUPPORTED_TARGET","Fixture binding")
        require(a["L"]==b["L"]==1,"UNSUPPORTED_TARGET","Byte-gap fixture only")
        require((a["S"],a["F"],a["V"])==(context["S"],context["F"],context["anchor"]),"VERSION_CONFLICT","Anchor identity")
        version=revision(context["current"])
        old,now=context["old_extents"],context["current_extents"]
        require(type(old) is list and type(now) is list,"INVALID_REQUEST","Extent lists")
        for rows in (old,now):
            for row in rows:
                require(type(row) in (list,tuple) and len(row)==3 and all(type(v) is int and 0<=v<2**64 for v in row) and row[2]>0 and row[1]+row[2]<2**64,"INVALID_REQUEST","Invalid extent")
            origins={}
            for origin,offset,length in rows:
                origins.setdefault(origin,[]).append((offset,offset+length))
            for seq in origins.values():
                seq.sort()
                require(all(x[1]<=y[0] for x,y in zip(seq,seq[1:])),"INVALID_REQUEST","Ambiguous origin identity")
        require(version!=a["V"] or old==now,"VERSION_CONFLICT","Same version with changed extents")
        now_size=sum(row[2] for row in now)
        x=int(a["W"])-1;y=x+1 if point else int(b["W"])-1
        require(0<=x<y<=sum(row[2] for row in old),"OUT_OF_BOUNDS","Anchor outside extent")
        q=Engine().project(3,old,now,x,y,True)
        if q["status"]=="NULL" and q.get("code")=="RANGE_DELETED":
            return {"state":"DELETED","elements":[],"target":target}
        require(q["status"]=="OK" and bool(q["ranges"]),"MAPPING_UNAVAILABLE","Projection unavailable")
        require(0<q["survived"]<=y-x,"INVALID_REQUEST","Invalid coverage")
        require(sum(j-i for i,j in q["ranges"])==q["survived"],"INVALID_REQUEST","Invalid coverage length")
        require(all(0<=i<j<=now_size for i,j in q["ranges"]),"OUT_OF_BOUNDS","Projection outside extent")
        def p(w):return dict(S=a["S"],F=a["F"],L=1,W=w,V=version)
        results=[]
        for i,j in q["ranges"]:
            if point:
                require(j-i==1 and len(q["ranges"])==1,"INVALID_REQUEST","Ambiguous point")
                results.append(element(dict(kind="coordinate",point=p(i+1))))
            else:results.append(element(dict(kind="coordinate_range",start=p(i+1),end=p(j+1))))
        return {"state":"SURVIVES","target":target,"elements":results,"coverage":q["coverage"]}
    except (Fault,KeyError,TypeError,ValueError,OverflowError) as e:
        return {"state":"UNKNOWN","reason":getattr(e,"code","INVALID_FIXTURE_CONTEXT")}
