"""Signed, opt-in external local resource read policy."""
from pathlib import Path
from common import require
from linker.b_policy_wire import permission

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
        a,h=permission(item["permission"])
        require((a|h)&~8==0,"INVALID_PERMISSION","External policy supports read only")
        require(path not in seen,"POLICY_CONFLICT","Duplicate external path")
        seen.add(path)
        out.append(dict(path=path,kind=item["kind"],permission="1000_auto" if a else "1000_allow" if h else "0000_auto"))
    return sorted(out,key=lambda x:x["path"])
