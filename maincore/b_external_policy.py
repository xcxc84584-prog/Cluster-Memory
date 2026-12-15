"""Restrictive local path rules, not an OS grant or inode-bound sandbox."""
import stat
from pathlib import Path
from common import require,Fault
from linker.external_policy_wire import rules
from linker.external_policy_wire import describe,check

def canonical_rules(rows,roots,prior=()):
    out=[]
    for item in rules(rows):
        try:
            path=Path(item["path"]).resolve(strict=True)
            info=path.stat()
            require(str(path)==item["path"],"INVALID_SOURCE","Owner review requires exact canonical path")
        except OSError as exc:
            # An unchanged prior path may have been quarantined. Never introduce
            # a new grant to a missing path; an Owner can remove the old rule.
            if item in prior and not Path(item["path"]).exists():out.append(item);continue
            raise Fault("SOURCE_NOT_FOUND","External policy source unavailable") from exc
        require(any(path.is_relative_to(Path(root)) for root in roots),"ACCESS_DENIED","External rule outside authorized roots")
        require((item["kind"]=="folder" and stat.S_ISDIR(info.st_mode)) or
                (item["kind"]=="file" and stat.S_ISREG(info.st_mode) and info.st_nlink==1),
                "INVALID_SOURCE","External rule requires ordinary file or directory")
        out.append(dict(item,path=str(path)))
    return rules(out)

