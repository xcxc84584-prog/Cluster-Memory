"""Offline authorized multi-survivor DELETE. No live routes."""
from common import require
from linker.abc_permit_fixture import issue
from linker.managed_wire import digest
from linker.abc_ec_isolated import dispatcher
from linker.abc_ec_fixture import spans
from plugins.F.managed_publish_multi import plan as publish
def prepare(store,key,principal,session,raw,clock=None):
    d=dispatcher();c=d("A","command.normalize",raw)["command"]
    require(c["operation"]=="DELETE" and c["location_code"]=="11" and c["target"]["kind"]=="coordinate_range","UNSUPPORTED_OPERATION","Multi-survivor DELETE only")
    a=c["target"]["start"]
    meta=store.metadata(a["S"],a["F"],principal,session,a["V"],spans)
    def ext(es):return [[e["origin"],e["origin_offset"],e["length"]] for e in es]
    p=d("C","delete.multi.plan",dict(command=c,anchor=meta["anchor"],current=meta["current"],old_extents=ext(meta["old_extents"]),current_extents=ext(meta["current_extents"])))["plan"]
    edit=p["edit"];foot=[];pos=0;ri=0;rr=edit["ranges"]
    for e in meta["current_extents"]:
        end=pos+e["length"]
        while ri<len(rr) and rr[ri][1]<=pos:ri+=1
        j=ri
        while j<len(rr) and rr[j][0]<end:
            a,b=rr[j];l=max(a,pos);r=min(b,end)
            if l<r:foot.append(dict(origin=e["origin"],start=e["origin_offset"]+l-pos,end=e["origin_offset"]+r-pos))
            j+=1
        pos=end
    require(sum(x["end"]-x["start"] for x in foot)==edit["d"],"HASH_MISMATCH","Footprint length")
    f=dict(V=meta["current"]["V"],spans=foot,gap=None,required="0001")
    q=meta["policy"];decision=d("B","footprint.evaluate",dict(policy=q,footprint=f))
    require(decision["decision"]=="ELIGIBLE","APPROVAL_REQUIRED" if decision["decision"]=="PENDING" else "ACCESS_DENIED","Exact footprint not authorized")
    claims=dict(principal=principal,session=session,S=edit["S"],F=edit["F"],operation_id=edit["operation_id"],
        command_digest=p["command_digest"],plan_digest=digest(p),footprint_digest=digest(f),edit_digest=digest(edit),policy_digest=digest(q),epoch=q["epoch"])
    return dict(plan=p,footprint=f,permit=issue(key,claims,clock() if clock else None))
def commit(store,principal,session,prepared,clock=None,hook=None):
    return store.guarded_commit(principal,session,prepared["plan"],prepared["footprint"],prepared["permit"],b"",publish,clock,hook)
