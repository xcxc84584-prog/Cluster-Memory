"""Public scoped external List inspection contract. No coordinate authority."""
import re
from common import require
MAX_BYTES=512*1024
MAX_REPLY=1_000_000
CV="unicode-codepoint/1"
PARENT="list.inspect"
STEPS=("binding-before","source-before","source-after","binding-after")
def hash_value(v):
    require(type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None,"INVALID_REQUEST","Expected lowercase SHA-256")
    return v
def parent_payload(p):
    require(type(p) is dict and {"storage_id","resource","format_ref"}<=set(p)<=
            {"storage_id","resource","format_ref","expected_sha256","expected_binding"},"INVALID_REQUEST","Invalid List inspection scope")
    for k in ("storage_id","format_ref"):
        require(type(p[k]) is str and 0<len(p[k])<=128,"INVALID_REQUEST","Explicit storage and format required")
    require(type(p["resource"]) is str and len(p["resource"])<=1024,"INVALID_RESOURCE","Invalid resource selector")
    for k in ("expected_sha256","expected_binding"):
        if k in p:hash_value(p[k])
    return p
def child_spec(p,step):
    require(step in STEPS,"ACCESS_DENIED","Unknown List delegation step")
    if step.startswith("binding"):
        return "F","de.binding",dict(format_ref=p["format_ref"],coordinate_version=CV)
    return "G","de.snapshot",dict(storage_id=p["storage_id"],resource=p["resource"],format_ref=p["format_ref"],include_data=step=="source-before")
