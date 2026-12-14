"""Published managed byte-gap binding. W is one-based byte gap; L=1."""
from common import require
from linker.abc_wire import exact,text_id,revision
VERSION="byte-gap/1"
TOKEN="managed-byte@1.0.0"
def binding(c):
    return (c.get("coordinate_version"),c.get("binding_token")) in ((VERSION,TOKEN),("byte-gap/fixture","binary/fixture"))
def validate(p):
    exact(p,("S","F"),("expected_revision","start","end"))
    text_id(p["S"]);text_id(p["F"])
    if "expected_revision" in p:revision(p["expected_revision"])
    require(("start" in p)==("end" in p),"INVALID_REQUEST","Both range endpoints required")
    if "start" in p:
        require("expected_revision" in p and all(type(p[k]) is int for k in ("start","end")) and 0<=p["start"]<p["end"]<2**53,"INVALID_REQUEST","Pinned nonempty byte range required")
    return p
