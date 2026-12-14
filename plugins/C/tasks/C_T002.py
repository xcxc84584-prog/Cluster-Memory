"""C fixture-only metadata plan. Not registered or callable via live Linker."""
from common import require
from linker.abc_wire import exact, location, u64
from ..native_bridge import Engine

def CP(p):
    exact(p,("kind",),("n","p","d","a","x","location_code","old","now","start","end","complete"))
    k=p["kind"]
    fields={"geometry":{"n","p","d","a"},"point":{"n","p","d","a","x"},
            "projection":{"location_code","old","now","start","end","complete"}}
    require(type(k) is str and k in fields and set(p)==fields[k]|{"kind"},"INVALID_REQUEST","Invalid fixture plan")
def VU(p):
    CP(p)
    # This is structural validation only. Live C_T001 still fails closed.
    if p["kind"]=="projection": location(p["location_code"])
    for k in ("n","p","d","a","x","start","end"):
        if k in p: u64(p[k])
def AE(p):
    e=Engine()
    if p["kind"]=="geometry":
        n,x,d,a=(int(p[k]) for k in ("n","p","d","a"))
        return dict(new_size=e.geometry(n,x,d,a),delta=a-d,deleted_range=[x,x+d],insert_gap=x)
    if p["kind"]=="point":
        return dict(position=e.point(*(int(p[k]) for k in ("n","p","d","a","x"))))
    return e.project(int(location(p["location_code"])),p["old"],p["now"],int(p["start"]),int(p["end"]),p["complete"])
def TrLog():
    return dict(task="C_T002",audit="NOT_CONNECTED",executed=False)
def execute(p):
    VU(p)
    return dict(plan=AE(p),executed=False,permit_issued=False,diagnostic=TrLog())
