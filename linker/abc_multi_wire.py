"""Fixture multi-span deletion contract. Ranges are original-current half-open bytes."""
from common import require
from linker.managed_wire import number
def ranges(value,size):
    require(type(value) is list and 1<=len(value)<=4096,"RESOURCE_LIMIT","Range count")
    out=[];last=0
    for x in value:
        require(type(x) is list and len(x)==2,"INVALID_REQUEST","Range shape")
        a,b=map(number,x)
        require(last<=a<b<=size,"OUT_OF_BOUNDS","Range ordering or overlap")
        out.append((a,b));last=b
    return out
