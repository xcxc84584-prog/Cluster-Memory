"""Offline exact origin-scope permission evaluation. Trusted metadata only."""
from common import require
from linker.abc_wire import exact,revision
from linker.managed_wire import number,digest
from .B_T003 import execute as evaluate,parse,mask
def CP(p):
    exact(p,("policy","footprint"))
    q=p["policy"];f=p["footprint"]
    exact(q,("general","ceiling","rules","gaps","epoch"))
    parse(q["general"]);mask(q["ceiling"]);number(q["epoch"])
    require(type(q["rules"]) is list and len(q["rules"])<=256 and type(q["gaps"]) is list and len(q["gaps"])<=256,"RESOURCE_LIMIT","Policy rules")
    for r in q["rules"]:
        exact(r,("origin","start","end","permission"));parse(r["permission"])
        require(0<number(r["origin"]) and number(r["start"])<number(r["end"]),"INVALID_REQUEST","Origin rule")
    for r in q["gaps"]:
        exact(r,("V","position","permission"));revision(r["V"]);number(r["position"]);parse(r["permission"])
    exact(f,("V","spans","gap","required"))
    revision(f["V"]);mask(f["required"])
    require(type(f["spans"]) is list and len(f["spans"])<=4096,"RESOURCE_LIMIT","Footprint")
    for x in f["spans"]:
        exact(x,("origin","start","end"));require(0<number(x["origin"]) and number(x["start"])<number(x["end"]),"INVALID_REQUEST","Footprint range")
    if f["gap"] is not None:number(f["gap"])
    require(bool(f["spans"]) or f["gap"] is not None,"INVALID_REQUEST","Empty footprint")
def VU(p):CP(p)
def AE(p):
    q,f=p["policy"],p["footprint"];checks=[]
    def check(rules,required):
        v=evaluate(dict(general=q["general"],absolute_rules=rules,location_code="11",required_mask=required,ceiling_mask=q["ceiling"]))
        checks.append(v["decision"])
    for x in f["spans"]:
        o,a,b=(number(x[k]) for k in ("origin","start","end"))
        rules=[r for r in q["rules"] if number(r["origin"])==o and number(r["start"])<b and number(r["end"])>a]
        cuts=sorted({a,b}|{max(a,number(r["start"])) for r in rules}|{min(b,number(r["end"])) for r in rules})
        for l,h in zip(cuts,cuts[1:]):
            check([r["permission"] for r in rules if number(r["start"])<=l and h<=number(r["end"])],f["required"])
    if f["gap"] is not None:
        # Explicit revision-bound gap grants only; no adjacent origin inheritance.
        check([r["permission"] for r in q["gaps"] if r["V"]==f["V"] and number(r["position"])==number(f["gap"])],"0100")
    decision="DENIED" if "DENIED" in checks else "PENDING" if "PENDING" in checks else "ELIGIBLE"
    return dict(decision=decision,policy_digest=digest(q),footprint_digest=digest(f),checks=len(checks),permit_issued=False)
def TrLog():return dict(task="B_T005",audit="NOT_CONNECTED")
def execute(p):
    VU(p);return dict(AE(p),diagnostic=TrLog())
