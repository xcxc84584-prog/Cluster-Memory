"""G resource snapshot: only MainCore-issued F delegation may enter.
Metadata identity is a change detector, not a hostile-writer-proof snapshot.
"""
import os,stat,hashlib,base64
from common import require,Fault
from security_wire import canonical
from ..runtime import run,cp,vu,trlog,load_space,load_format
from ..adapters import resource,root_path,agent_read_rule
from ..external_mutation import sample,owned
MAX_SNAPSHOT=1024*1024

from .G2_T010 import identity, path_identity

def AE(c,p):
    require("delegation" in c.r,"ACCESS_DENIED","F delegation required")
    require(set(p)=={"storage_id","resource","format_ref","include_data","expected_revision"},
            "INVALID_REQUEST","Invalid snapshot scope")
    space=load_space(c,p["storage_id"])
    require(space["adapter"]=="local","UNSUPPORTED_OPERATION","F snapshot supports local files only")
    require(space["format"]==p["format_ref"],"VERSION_MISMATCH","Mounted G1 format differs")
    fmt=load_format(c,space["format"])
    path=resource(c,space,p["resource"])
    root=root_path(c,space["source"],space)
    rid=path.relative_to(root).as_posix() if root.is_dir() else path.name
    try:
        require(path.is_file(),"INVALID_RESOURCE","Regular file required")
        with path.open("rb") as f:
            before=os.fstat(f.fileno())
            require(stat.S_ISREG(before.st_mode),"INVALID_RESOURCE","Regular file required")
            key=identity(f)
            require(path_identity(path)==key,"REVISION_CHANGED","Resource changed before read")
            revision=hashlib.sha256(canonical([space["storage_id"],rid,space["format"],str(path),key])).hexdigest()
            expected=p["expected_revision"]
            require(expected is None or expected==revision,"REVISION_CHANGED","Pinned source revision differs")
            data=None
            if p["include_data"]:
                limit=min(MAX_SNAPSHOT,c.policy["buffer_limit"])
                require(before.st_size<=limit,"RESOURCE_LIMIT","F integrated text snapshot exceeds limit")
                data=f.read(before.st_size+1)
                require(len(data)==before.st_size,"REVISION_CHANGED","Source size changed")
            if agent_read_rule(c,path):
                observed=sample(path,(0,len(data) if data is not None else 0))
                require(owned(c,path,observed) and (data is None or observed[2]==data),
                        "ACCESS_DENIED","Agent provenance changed during F snapshot")
            require(identity(f)==key and path_identity(path)==key,
                    "REVISION_CHANGED","Resource changed during read")
    except OSError as exc:
        raise Fault("SOURCE_NOT_FOUND","Local resource unavailable") from exc
    vu(c,p,8,False)
    result=dict(storage_id=space["storage_id"],resource_id=rid,format_ref=space["format"],
                format=fmt,size=before.st_size,revision=revision)
    if data is not None: result["data"]=base64.b64encode(data).decode("ascii")
    return result

def execute(c,p):
    return run(c,"G2_T011",p,AE,cp,vu,trlog,8,False)

