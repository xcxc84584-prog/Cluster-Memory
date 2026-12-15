"""Restrictive local path rules, not an OS grant or inode-bound sandbox."""
import stat
from pathlib import Path
from common import require,Fault
from linker.external_policy_wire import rules
from linker.b_policy_wire import permission

def canonical_rules(rows,roots):
    out=[]
    for item in rules(rows):
        try:
            path=Path(item["path"]).resolve(strict=True)
            info=path.stat()
        except OSError as exc:raise Fault("SOURCE_NOT_FOUND","External policy source unavailable") from exc
        require(any(path.is_relative_to(Path(root)) for root in roots),"ACCESS_DENIED","External rule outside authorized roots")
        require((item["kind"]=="folder" and stat.S_ISDIR(info.st_mode)) or
                (item["kind"]=="file" and stat.S_ISREG(info.st_mode) and info.st_nlink==1),
                "INVALID_SOURCE","External rule requires ordinary file or directory")
        out.append(dict(item,path=str(path)))
    return rules(out)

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

def check(policy,path):
    if policy is None:return
    row=select(policy,path)
    a,h=permission(row["permission"]) if row else (0,0)
    require(a|h,"ACCESS_DENIED","External resource policy denies read")
    require(a&8,"APPROVAL_REQUIRED","External read requires owner approval; no approval issuer connected")
