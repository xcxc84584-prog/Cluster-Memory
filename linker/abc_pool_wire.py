"""Bounded framed control transport. Fixture only."""
import json,struct
from common import require,Fault
from linker.abc_wire import MAX_FRAME,decode,exact
ROUTES={"A":frozenset(("command.normalize",)),"B":frozenset(("footprint.evaluate","apm.evaluate")),"C":frozenset(("mutation.plan","read.plan","delete.multi.plan","compact.plan"))}
def encode(o):
    b=json.dumps(o,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")
    require(0<len(b)<=MAX_FRAME,"RESOURCE_LIMIT","Control frame budget")
    return struct.pack(">I",len(b))+b
def take(stream,n):
    b=bytearray()
    while len(b)<n:
        a=stream.read(n-len(b))
        if not a:raise EOFError("Incomplete frame")
        b.extend(a)
    return bytes(b)
def receive(stream):
    n=struct.unpack(">I",take(stream,4))[0]
    require(0<n<=MAX_FRAME,"RESOURCE_LIMIT","Invalid frame size")
    return decode(take(stream,n))
def result(r,rep):
    require(type(rep) is dict and rep.get("protocol")=="linker/1" and rep.get("request_id")==r["request_id"] and rep.get("trace_id")==r["trace_id"],"PROTOCOL_ERROR","Response correlation")
    if rep.get("status")=="error":
        exact(rep,("protocol","request_id","trace_id","status","code","message"))
        require(type(rep["code"]) is str and type(rep["message"]) is str,"PROTOCOL_ERROR","Error response")
        return None,Fault(rep["code"],rep["message"])
    exact(rep,("protocol","request_id","trace_id","status","code","result"))
    require(rep["status"]=="success" and rep["code"]=="OK" and type(rep["result"]) is dict,"PROTOCOL_ERROR","Result shape")
    return rep["result"],None
