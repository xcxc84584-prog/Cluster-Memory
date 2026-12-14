"""Shared DFCS timing rules, used by G and managed DE intent scheduling."""
from common import require
def due_at(mode,delay,interval,now):
    require(mode in ("DD","UD","GT"),"INVALID_DELIVERY","Unknown mode")
    require(type(delay) is int and delay>=0 and (mode=="GT" or delay==0),"INVALID_DELIVERY","Invalid delay")
    require(type(interval) in (int,float) and interval>0,"INVALID_CONFIG","UD interval")
    return (int(now//interval)+1)*interval if mode=="UD" else now+delay
def pools():
    return [dict(rwxd=f"{i:04b}",entries=0,states={}) for i in range(16)]
