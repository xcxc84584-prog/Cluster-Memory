"""Offline ABC event-chain harness. Direct calls are fixture-only, not production Linker.
No bulk data is passed to A/B/C. Trusted test process; no live authorization.
"""
from common import require
from linker.abc_permit_fixture import issue
from linker.managed_wire import digest,number
from plugins.A.tasks.A_T001 import execute as normalize
from plugins.B.tasks.B_T005 import execute as evaluate
from plugins.C.tasks.C_T003 import execute as locate
from plugins.F.managed_tree import Tree
from plugins.F.managed_publish_delta import plan as publish
def spans(port,m,start,end):return Tree(port).spans(m["root"],start,end)
def prepare(store,key,principal,session,raw,clock=None,dispatch=None):
    if dispatch is None:
        dispatch=lambda t,o,p: {"A":normalize,"B":evaluate,"C":locate}[t](p)
    c=dispatch("A","command.normalize",raw)["command"]
    require(c["target"]["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Fixture range required")
    a=c["target"]["start"]
    meta=store.metadata(a["S"],a["F"],principal,session,a["V"],spans)
    def ext(es):return [(e["origin"],e["origin_offset"],e["length"]) for e in es]
    plan=dispatch("C","mutation.plan",dict(command=c,anchor=meta["anchor"],current=meta["current"],
                     old_extents=ext(meta["old_extents"]),current_extents=ext(meta["current_extents"])))["plan"]
    edit=plan["edit"];start=edit["p"];end=start+edit["d"];p=0;foot=[]
    for e in meta["current_extents"]:
        l=max(start,p);r=min(end,p+e["length"])
        if l<r:foot.append(dict(origin=e["origin"],start=e["origin_offset"]+l-p,end=e["origin_offset"]+r-p))
        p+=e["length"]
    f=dict(V=meta["current"]["V"],spans=foot,gap=start if edit["bytes"] else None,
           required={"INSERT":"0100","UPDATE":"0101","DELETE":"0001"}[c["operation"]])
    q=meta["policy"];decision=dispatch("B","footprint.evaluate",dict(policy=q,footprint=f))
    require(decision["decision"]=="ELIGIBLE","APPROVAL_REQUIRED" if decision["decision"]=="PENDING" else "ACCESS_DENIED","Exact footprint not authorized")
    claims=dict(principal=principal,session=session,S=edit["S"],F=edit["F"],operation_id=edit["operation_id"],
                command_digest=plan["command_digest"],plan_digest=digest(plan),footprint_digest=digest(f),
                edit_digest=digest(edit),policy_digest=digest(q),epoch=q["epoch"])
    return dict(plan=plan,footprint=f,permit=issue(key,claims,clock() if clock else None))
def commit(store,principal,session,prepared,data,clock=None,hook=None):
    return store.guarded_commit(principal,session,prepared["plan"],prepared["footprint"],prepared["permit"],data,publish,clock,hook)
