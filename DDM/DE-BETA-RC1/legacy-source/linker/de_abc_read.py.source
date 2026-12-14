"""DE managed source READ adapter; delegates all access to signed ABC.
Only the existing byte-gap beta binding is supported; no coordinate conversion,
grant issuance, direct FG access, or public retrieval endpoint.
"""
import base64,binascii
from common import call,require,Fault
from linker.abc_wire import CONTRACT,exact,text_id,revision,u64
from linker.de_wire import element
from plugins.A.tasks.A_T001 import execute as normalize

LIMIT=1<<20
CV="byte-gap/fixture"
BINDING="binary/fixture"

def read_command(target,current,operation_id,*,coordinate_version,binding_token):
    require(coordinate_version==CV and binding_token==BINDING,
            "UNSUPPORTED_TARGET","Explicit managed byte-gap binding required")
    e=element(target)
    require(e["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Range proof required")
    a,b=e["start"],e["end"]
    require(int(a["L"])==int(b["L"])==1,"UNSUPPORTED_TARGET","Byte-gap line")
    require(type(current) is dict and all(k in current for k in ("S","F","V","I")),"INVALID_REQUEST","Current manifest identity")
    require((text_id(current["S"]),text_id(current["F"]))==(a["S"],a["F"]),
            "INVALID_REQUEST","Target resource mismatch")
    require(0<int(b["W"])-int(a["W"])<=LIMIT,"RESOURCE_LIMIT","Source range budget")
    raw=dict(contract_version=CONTRACT,operation_id=text_id(operation_id),operation="READ",
             target=e,location_code="11",coordinate_version=CV,binding_token=BINDING,
             expected_current_revision=revision(current["V"]),expected_iteration=u64(current["I"]))
    return normalize(raw)["command"]

def read(target,current,operation_id,*,coordinate_version,binding_token,session):
    cmd=read_command(target,current,operation_id,coordinate_version=coordinate_version,binding_token=binding_token)
    # No caller-supplied grant, provenance, permit or replacement transport.
    result=call("MainCore","abc.execute",{"command":cmd},session=session)
    require(type(result) is dict and result.get("status")=="READ"
            and result.get("encoding")=="base64" and result.get("V")==cmd["expected_current_revision"],
            "PROTOCOL_ERROR","ABC read identity")
    rr=result.get("ranges")
    require(type(rr) is list and 0<len(rr)<=4096,"PROTOCOL_ERROR","ABC range result")
    total=0;last=0
    for r in rr:
        require(type(r) is list and len(r)==2 and all(type(x) is int for x in r)
                and last<=r[0]<r[1],"PROTOCOL_ERROR","ABC range bounds")
        total+=r[1]-r[0];last=r[1]
    require(0<total<=LIMIT and total<=int(cmd["target"]["end"]["W"])-int(cmd["target"]["start"]["W"]),
            "RESOURCE_LIMIT","ABC result range budget")
    encoded=result.get("data")
    require(type(encoded) is str and len(encoded)<=((total+2)//3)*4,"PROTOCOL_ERROR","ABC result encoding")
    try:raw=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):raise Fault("PROTOCOL_ERROR","ABC invalid bytes") from None
    require(len(raw)==total,"INTEGRITY_ERROR","ABC source length")
    return dict(data=raw,ranges=rr,V=result["V"])
