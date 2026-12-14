"""Managed ABC full-resource snapshot command contract, no storage or grants."""
from common import Fault,require
from linker.abc_wire import text_id,revision,u64
LIMIT=1<<20
CV="byte-gap/fixture"
BINDING="binary/fixture"

def snapshot(m):
    require(type(m) is dict,"INVALID_REQUEST","Managed snapshot required")
    try:s,f,v,i,n=text_id(m["S"]),text_id(m["F"]),revision(m["V"]),int(u64(m["I"])),int(u64(m["size"],1))
    except KeyError as e:raise Fault("INVALID_REQUEST","Incomplete snapshot") from e
    require(n<=LIMIT,"RESOURCE_LIMIT","Managed List size")
    # RC3 manifest does not expose a binding field; the ABC command route checks it.
    require(m.get("binding_token",BINDING)==BINDING,"UNSUPPORTED_TARGET","Managed byte-gap fixture only")
    return s,f,v,i,n

def command(m,op,operation_id):
    s,f,v,i,n=snapshot(m)
    def p(w):return dict(S=s,F=f,L=1,W=w,V=v)
    return dict(contract_version="abc-command/2",operation_id=text_id(operation_id),operation=op,
                target=dict(kind="coordinate_range",start=p(1),end=p(n+1)),
                location_code="00",coordinate_version=CV,binding_token=BINDING,
                expected_current_revision=v,expected_iteration=u64(i))


def insert(m,pos,operation_id,data):
    import hashlib
    from plugins.A.tasks.A_T001 import execute as normalize
    s,f,v,i,n=snapshot(m)
    require(type(pos) is int and 0<=pos<=n,"OUT_OF_BOUNDS","Insertion gap")
    require(type(data) is bytes and 0<len(data)<=LIMIT-n,"RESOURCE_LIMIT","Managed insertion budget")
    cmd=command(m,"INSERT",operation_id)
    point=dict(S=s,F=f,L=1,W=pos+1,V=v)
    cmd["target"]=dict(kind="coordinate_range",start=point,end=dict(point))
    cmd["data_ref"]=dict(id="de-event",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary")
    return normalize(cmd)["command"]
