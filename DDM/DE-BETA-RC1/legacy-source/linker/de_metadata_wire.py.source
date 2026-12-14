"""Strict declaration control-plane contract, no grant or storage authority."""
from common import require
from linker.abc_wire import exact,text_id,u64
from linker.de_wire import declaration_ref

ROUTES={"create":4,"list":8,"revise":5,"deactivate":1}
PAGE_MAX=8
# Conservative beta protocol bounds, not measured capacity or runtime tuning.
MAX_DECLARATIONS=4096
# Each successful declaration/revision creates one receipt; each revision
# can retire and revoke at most once each. Reserve capacity for both.
MAX_RECEIPTS=3*MAX_DECLARATIONS

def validate(p):
    exact(p,("plugin","scope","action","body"))
    require(p["plugin"] in ("D","E"),"INVALID_REQUEST","DE plugin")
    text_id(p["scope"])
    action=p["action"]
    require(type(action) is str and action in ROUTES,"UNSUPPORTED_OPERATION","Declaration action only")
    b=p["body"]
    if action=="list":
        exact(b,(),("after","limit"))
        limit=b.get("limit",PAGE_MAX)
        require(type(limit) is int and 1<=limit<=PAGE_MAX,"RESOURCE_LIMIT","Declaration page")
        if b.get("after") is not None:
            ref=declaration_ref(b["after"])
            require(int(ref["revision"])<2**53,"INVALID_REQUEST","Cursor revision")
    elif action=="create":
        exact(b,("operation_id","id","name","description"))
        text_id(b["id"]);text_id(b["name"])
    elif action=="revise":
        exact(b,("operation_id","id","expected","description"))
        text_id(b["id"]);require(int(u64(b["expected"],1))<2**53,"INVALID_REQUEST","Revision")
    else:
        exact(b,("operation_id","ref","state"))
        ref=declaration_ref(b["ref"])
        require(int(ref["revision"])<2**53 and b["state"] in ("RETIRED","REVOKED"),"INVALID_REQUEST","Declaration transition")
    if action!="list":text_id(b["operation_id"])
    if action in ("create","revise"):
        d=b["description"]
        require(type(d) is str and len(d)<=8192 and not any(0xD800<=ord(x)<=0xDFFF for x in d),"INVALID_REQUEST","Declaration description")
        require(len(d.encode("utf-8"))<=8192,"RESOURCE_LIMIT","Declaration description bytes")
    return ROUTES[action]
