"""F scoped List binding Task; authority issued R child required."""
from common import require
from linker.de_live_wire import CV
from . import persistent
def CP(r):
    p=r["payload"]
    require(set(p)=={"format_ref","coordinate_version"} and p["coordinate_version"]==CV,
            "INVALID_REQUEST","Explicit UTF-8 List binding required")
    return p
def VU(r,checkpoint):
    require("de_parent" in r.get("delegation",{}),"ACCESS_DENIED","List binding delegation required")
    checkpoint()
def AE(p):
    fn,token=persistent.resolve(p["format_ref"],p["coordinate_version"])
    require(fn.id=="utf8@1.0.0","UNSUPPORTED_TARGET","List requires builtin UTF-8 binding")
    return dict(format_ref=p["format_ref"],coordinate_version=CV,function_id=fn.id,binding_token=token)
def TrLog(r):
    # F dispatch owns the request-linked terminal performance/error audit.
    return r["trace_id"]
def execute(r,checkpoint):
    p=CP(r);VU(r,checkpoint);out=AE(p);VU(r,checkpoint);TrLog(r);return out
