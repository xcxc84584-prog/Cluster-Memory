"""Pure version proposals. No persistence, authorization or publication."""
from common import require
from linker.abc_wire import exact, revision, u64, text_id, U64_MAX

def CP(p):
    exact(p,("state","action"),("expected_V","expected_I","expected_P","new_V","new_manifest_id","new_valid"))
    a=p["action"]; s=p["state"]
    require(a in ("inspect","mutation","policy","no_change"),"INVALID_REQUEST","Unknown action")
    exact(s,("S","F","V","I","P","valid","manifest_id","binding_token"))
    for k in ("S","F","manifest_id","binding_token"): text_id(s[k])
    revision(s["V"]); u64(s["I"]); u64(s["P"])
    require(type(s["valid"]) is bool,"INVALID_REQUEST","Invalid validity")
    expected={"state","action"}
    if a!="inspect": expected|={"expected_V","expected_I","expected_P"}
    if a=="mutation":
        expected|={"new_V","new_manifest_id","new_valid"}
    require(set(p)==expected,"INVALID_REQUEST","Missing or unexpected transition fields")
    if a=="mutation":
        revision(p["new_V"]); text_id(p["new_manifest_id"])
        require(type(p["new_valid"]) is bool,"INVALID_REQUEST","Invalid new validity")
def VU(p):
    CP(p)
    s=p["state"]
    if p["action"]!="inspect":
        require(revision(p["expected_V"])==s["V"] and int(u64(p["expected_I"]))==int(u64(s["I"])) and int(u64(p["expected_P"]))==int(u64(s["P"])),"VERSION_CONFLICT","CAS snapshot differs")
def inc(v):
    require(int(v)<U64_MAX,"VERSION_OVERFLOW","Generation exhausted")
    return u64(str(int(v)+1))
def AE(p):
    s=dict(p["state"]); s["I"]=u64(s["I"]); s["P"]=u64(s["P"])
    if p["action"]=="mutation":
        require(s["valid"],"RESOURCE_INVALID","Invalid resource")
        require(p["new_V"]!=s["V"] and p["new_manifest_id"]!=s["manifest_id"],"VERSION_CONFLICT","New identity required")
        s.update(V=p["new_V"],I=inc(s["I"]),manifest_id=p["new_manifest_id"],valid=p["new_valid"])
    elif p["action"]=="policy": s["P"]=inc(s["P"])
    return s
def TrLog():
    return dict(task="B_T002",audit="NOT_CONNECTED",executed=False)
def execute(p):
    VU(p)
    return dict(proposed_state=AE(p),published=False,diagnostic=TrLog())
