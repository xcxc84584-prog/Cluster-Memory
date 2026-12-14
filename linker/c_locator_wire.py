"""Public C point location contract. No caller-supplied source evidence."""
from common import require
from linker.abc_wire import revision,text_id
OPS=("locate.calculate","locate.reverse")
def point(p):
    require(type(p) is dict and set(p)=={"S","F","L","W","V"},"INVALID_REQUEST","Five coordinate fields required")
    text_id(p["S"]);text_id(p["F"]);revision(p["V"])
    for k in ("L","W"):require(type(p[k]) is int and 1<=p[k]<2**53,"COORDINATE_OUT_OF_RANGE","Positive safe coordinate required")
    return p
def validate(op,p):
    require(op in OPS and type(p) is dict,"UNSUPPORTED_OPERATION","Unknown C location route")
    key="address" if op==OPS[0] else "coordinate"
    require({"storage_id","resource","format_ref","coordinate_version",key}<=set(p)<=
        {"storage_id","resource","format_ref","coordinate_version","binding_token","expected_revision",key},
        "INVALID_REQUEST","Exact C location scope required")
    for k in ("storage_id","format_ref","coordinate_version"):text_id(p[k])
    require(type(p["resource"]) is str and len(p["resource"])<=1024,"INVALID_REQUEST","Invalid resource selector")
    if "binding_token" in p:revision(p["binding_token"])
    if "expected_revision" in p:revision(p["expected_revision"])
    if key=="address":
        require(type(p[key]) is int and 0<=p[key]<2**40,"ADDRESS_OUT_OF_RANGE","Address outside supported range")
    else:
        point(p[key]);require(p[key]["S"]==p["storage_id"],"INVALID_REQUEST","Coordinate storage identity differs")
        require("binding_token" in p,"VERSION_MISMATCH","Reverse requires the current binding token")
        require("expected_revision" not in p or p["expected_revision"]==p[key]["V"],"REVISION_CHANGED","Conflicting revision pins")
    return p
def child_spec(op,p):
    validate(op,p)
    return op.split(".")[1],{k:v for k,v in p.items() if k!="expected_revision"}
