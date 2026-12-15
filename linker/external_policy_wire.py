"""Signed, opt-in external local resource read policy."""
from pathlib import Path
from common import require
import re
from common import Fault

# Separate external policy grammar; do not expand existing route/segment masks.
def masks(value):
    require(type(value) is str and 1<=len(value)<=128,"INVALID_PERMISSION","Invalid external mode")
    out={m:0 for m in ("auto","allow","agent")};seen=set();used=0
    for part in value.split("+"):
        m=re.fullmatch(r"([01]{4})_(auto|allow|agent)",part)
        require(m is not None and m[2] not in seen,"INVALID_PERMISSION","Invalid or repeated external mode")
        n=int(m[1],2);require(not (used&n),"POLICY_CONFLICT","External modes overlap")
        seen.add(m[2]);used|=n;out[m[2]]=n
    require(not used&2 and not out["allow"]&~8,"INVALID_PERMISSION","External X and W/D_allow are not implemented")
    return out["auto"],out["allow"],out["agent"]

def reserved(path):
    return any(x.casefold().startswith(".cm-writeback-") for x in Path(path).parts)
from security_wire import canonical

def rules(rows):
    require(type(rows) is list and len(rows)<=256,"INVALID_REQUEST","Invalid external rule list")
    out=[];seen=set()
    for item in rows:
        require(type(item) is dict and set(item)=={"path","kind","permission"},"INVALID_REQUEST","Exact external rule fields required")
        path=item["path"]
        require(type(path) is str and 1<=len(path)<=4096 and not any(ord(ch)<32 for ch in path)
                and Path(path).is_absolute() and ".." not in Path(path).parts,
                "INVALID_REQUEST","Absolute local resource path required")
        require(item["kind"] in ("file","folder"),"INVALID_REQUEST","Invalid external rule kind")
        a,h,g=masks(item["permission"])
        require(not reserved(path),"INVALID_RESOURCE","Internal recovery paths cannot receive policy")
        require(path not in seen,"POLICY_CONFLICT","Duplicate external path")
        seen.add(path)
        out.append(dict(path=path,kind=item["kind"],permission="+".join(f"{n:04b}_{m}" for n,m in ((a,"auto"),(h,"allow"),(g,"agent")) if n) or "0000_auto"))
    require(len(canonical(out))<=24576,"RESOURCE_LIMIT","External policy exceeds wire budget")
    return sorted(out,key=lambda x:x["path"])

def select(rows,path):
    parts=Path(path).parts
    matches=[]
    for row in rows:
        key=Path(row["path"]).parts
        # Compare exact canonical component spelling (not Windows case folding).
        if parts==key or (row["kind"]=="folder" and parts[:len(key)]==key):
            matches.append(row)
    return max(matches,key=lambda x:len(Path(x["path"]).parts),default=None)

def describe(policy,path):
    if policy is None:return {"status":"UNAVAILABLE"}
    row=select(policy,path)
    return dict(status="VERIFIED_POLICY",permission=row["permission"] if row else "0000_auto",
                explicit=bool(row and row["path"]==str(path)),source=row["path"] if row else None)

def check(policy,path,need=8,owned=False,creating=False):
    if policy is None:
        require(need==8,"ACCESS_DENIED","Signed external policy required for mutation");return
    row=select(policy,path)
    a,h,g=masks(row["permission"]) if row else (0,0,0)
    allowed=a|(g if owned or creating and need==4 else 0)
    require((allowed|h)&need==need,"ACCESS_DENIED","External policy or verified Agent provenance denies operation")
    require(allowed&need==need,"APPROVAL_REQUIRED","External operation requires Owner approval")

def delete_ceiling(policy):
    # Only signed external D rules can add D to a session's external scope.
    return bool(policy.get("b_owner_public_key") and any((masks(x["permission"])[0]|masks(x["permission"])[2])&1
                     for x in policy.get("b_external_rules",[])))
