"""G private read-only external List snapshot; no diagnostic or direct file-path API."""
import os,stat,hashlib,base64
from common import require,Fault
from security_wire import canonical
from linker.de_live_wire import MAX_BYTES
from ..runtime import run,vu,trlog,load_space,load_format
from ..adapters import resource,root_path,agent_read_rule
from ..external_mutation import sample,owned
def CP(p):
    require(set(p)=={"storage_id","resource","format_ref","include_data"} and type(p["include_data"]) is bool,
            "INVALID_REQUEST","Exact List snapshot scope required")
    return p
def VU(c,p,need,diagnostic):
    require("de_parent" in c.r.get("delegation",{}),"ACCESS_DENIED","List snapshot delegation required")
    return vu(c,p,need,diagnostic)
def ident(f):
    s=os.fstat(f.fileno())
    require(stat.S_ISREG(s.st_mode),"INVALID_RESOURCE","Regular file required")
    if os.name=="nt":
        from .G2_T010 import identity
        key=identity(f)
    else:key=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    return s.st_size,key
def AE(c,p):
    s=load_space(c,p["storage_id"])
    require(s["adapter"]=="local" and s["mode"]=="read-only","UNSUPPORTED_TARGET","External List requires read-only local mount")
    require(s["format"]==p["format_ref"],"VERSION_MISMATCH","Mounted format mismatch")
    load_format(c,s["format"])
    path=resource(c,s,p["resource"]);root=root_path(c,s["source"],s)
    rid=path.relative_to(root).as_posix() if root.is_dir() else path.name
    try:
        require(path.is_file(),"INVALID_RESOURCE","Regular file required")
        with path.open("rb") as h:
            size,key=ident(h);require(0<=size<=min(MAX_BYTES,c.policy["buffer_limit"]),"RESOURCE_LIMIT","External List snapshot byte limit")
            raw=h.read(size+1)
            require(len(raw)==size and ident(h)==(size,key),"REVISION_CHANGED","List changed during read")
            if agent_read_rule(c,path):
                observed=sample(path,(0,size))
                require(owned(c,path,observed) and raw==observed[2],"ACCESS_DENIED","Agent provenance changed during List snapshot")
            with resource(c,s,p["resource"]).open("rb") as check:
                require(ident(check)==(size,key),"REVISION_CHANGED","List source replaced")
    except OSError as exc:raise Fault("SOURCE_NOT_FOUND","External List source unavailable") from exc
    digest=hashlib.sha256(raw).hexdigest()
    revision=hashlib.sha256(canonical([s["storage_id"],rid,s["format"],key,digest])).hexdigest()
    VU(c,p,8,False)
    out=dict(storage_id=s["storage_id"],resource_id=rid,format_ref=s["format"],size=size,sha256=digest,revision=revision)
    if p["include_data"]:out["data"]=base64.b64encode(raw).decode("ascii")
    return out
def TrLog(c,typ,task,**fields):return trlog(c,typ,task,**fields)
def execute(c,p):return run(c,"GDE_T001",p,AE,CP,VU,TrLog,8,False)

