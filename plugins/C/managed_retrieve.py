"""C strict current managed range planner; no historical projection or point guessing."""
from common import require
from linker.de_wire import element
def range_plan(e,m):
    e=element(e)
    require(e["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Text retrieval requires an explicit nonempty byte range")
    a,b=e["start"],e["end"]
    require(a["S"]==b["S"]==m["S"] and a["F"]==b["F"]==m["F"] and int(a["L"])==int(b["L"])==1,
            "UNSUPPORTED_TARGET","Managed byte-gap coordinates require L=1 and matching resource")
    require(a["V"]==b["V"]==m["V"],"VERSION_CONFLICT","Index coordinate revision differs from the managed head")
    x,y=int(a["W"])-1,int(b["W"])-1
    require(0<=x<y<=m["size"],"OUT_OF_BOUNDS","Index range exceeds managed head")
    return x,y
