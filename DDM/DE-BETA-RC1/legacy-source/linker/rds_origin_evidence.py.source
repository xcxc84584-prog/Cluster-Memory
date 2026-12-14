"""RDS preflight evidence, not an authorization token or delivery ACK."""
from common import require
from linker.abc_wire import exact,u64

def validate(spans,total):
    require(type(spans) is list and 0<len(spans)<=4096,"PROTOCOL_ERROR","Origin evidence shape")
    require(type(total) is int and 0<total<=1<<20,"RESOURCE_LIMIT","Origin evidence byte budget")
    out=[];size=0
    for item in spans:
        exact(item,("origin","start","end"))
        o,a,b=(int(u64(item[k],1 if k=="origin" else 0)) for k in ("origin","start","end"))
        require(a<b,"PROTOCOL_ERROR","Empty origin interval")
        size+=b-a
        require(size<=total,"INTEGRITY_ERROR","Origin evidence length")
        out.append(dict(origin=u64(str(o)),start=u64(str(a)),end=u64(str(b))))
    require(size==total,"INTEGRITY_ERROR","Origin evidence length")
    return out
