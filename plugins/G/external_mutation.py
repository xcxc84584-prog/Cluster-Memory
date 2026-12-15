"""G-local bounded writeback and provenance. Trusted-local cooperative writers only.
No agent-supplied ownership, no arbitrary shell, no recursive delete.
A recovery directory survives ambiguous outcomes. No distributed DB/FS atomicity.
"""
import os,stat,hashlib,base64,tempfile,json,re
from pathlib import Path
from common import require,Fault
from security_wire import canonical
from linker.external_policy_wire import check,reserved
from linker.external_read_review_wire import identity
from .runtime import vu,load_space

LIMIT=65536

def schema(c):
    c.db.execute("""CREATE TABLE IF NOT EXISTS external_provenance(
        path TEXT PRIMARY KEY,environment TEXT NOT NULL,identity TEXT NOT NULL,sha256 TEXT NOT NULL)""")

def ordinary(p):
    info=p.lstat()
    require(not stat.S_ISLNK(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400,
            "ACCESS_DENIED","Linked or reparse path unavailable")
    return info

def sample(path):
    try:
        before=ordinary(path);key=identity(before)
        require(before.st_size<=LIMIT,"RESOURCE_LIMIT","Writeback/provenance limited to 65536 bytes")
        with path.open("rb") as f:
            require(identity(os.fstat(f.fileno()))==key,"REVISION_CHANGED","File replaced")
            data=f.read(LIMIT+1)
            require(len(data)==before.st_size and identity(os.fstat(f.fileno()))==key
                    and identity(ordinary(path))==key,"REVISION_CHANGED","File changed")
        return key,hashlib.sha256(data).hexdigest(),data,before
    except OSError as exc:raise Fault("SOURCE_NOT_FOUND","Ordinary local file unavailable") from exc

def owned(c,path,observed=None):
    if not c.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='external_provenance'").fetchone():return False
    row=c.db.execute("SELECT environment,identity,sha256 FROM external_provenance WHERE path=?",(str(path),)).fetchone()
    if not row or row[0]!=c.grant.get("environment_id"):return False
    try:key,digest,_,_=observed or sample(path)
    except (Fault,OSError):return False
    return row[1]==canonical(key).decode("ascii") and row[2]==digest

def remember(c,path):
    key,digest,_,_=sample(path);schema(c)
    c.db.execute("INSERT OR REPLACE INTO external_provenance VALUES(?,?,?,?)",
                 (str(path),c.grant["environment_id"],canonical(key).decode("ascii"),digest))

def path_for(c,p,create=False):
    from .adapters import root_path
    s=load_space(c,p["storage_id"])
    require(s["adapter"]=="local","ACCESS_DENIED","Writeback is local only")
    root=root_path(c,s["source"])
    require(str(root)==s["source"],"REVISION_CHANGED","Mounted root changed")
    name=p.get("resource","")
    require(type(name) is str and len(name)<=4096 and not any(ord(ch)<32 for ch in name),
            "INVALID_RESOURCE","Invalid relative resource")
    rel=Path(name)
    require(not rel.is_absolute() and not rel.drive and not reserved(rel)
            and all(x not in (".","..") and not any(ch in x for ch in '<>:"|?*') and not x.endswith((" ","."))
                    and not re.fullmatch(r"(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])",x.split(".")[0],re.I)
                    for x in rel.parts),"INVALID_RESOURCE","Ordinary relative resource required")
    if root.is_dir():
        require(bool(rel.parts),"INVALID_RESOURCE","Select a file, not a folder")
        path=root.joinpath(*rel.parts)
    else:
        require(not name and not create,"INVALID_RESOURCE","Single-file registration cannot create a resource")
        path=root
    # Reject links/reparse points in the entire existing path, not just leaf.
    for x in reversed(path.parents):
        require(stat.S_ISDIR(ordinary(x).st_mode),"INVALID_RESOURCE","Ordinary parent directory required")
    require(str(path.parent.resolve(strict=True))==str(path.parent),"INVALID_RESOURCE","Canonical parent required")
    if create:
        require(not os.path.lexists(path),"DESTINATION_EXISTS","Create never overwrites an existing file")
    else:
        require(str(path.resolve(strict=True))==str(path),"INVALID_RESOURCE","Canonical file required")
        ordinary(path)
    return path

def CP(p,op):
    fields={"storage_id","resource"}|({"expected_sha256"} if op in ("native.replace","native.delete","native.patch") else set())|({"data"} if op in ("native.create","native.replace","native.patch") else set())
    if op=="native.patch":fields|={"offset","length","expected_revision"}
    require(type(p) is dict and set(p)==fields and type(p["storage_id"]) is str,"INVALID_REQUEST","Exact native mutation fields required")
    if "expected_sha256" in p:require(type(p["expected_sha256"]) is str and re.fullmatch("[a-f0-9]{64}",p["expected_sha256"]),"INVALID_REQUEST","Expected content SHA-256 required")
    if op=="native.patch":
        require(type(p["offset"]) is int and type(p["length"]) is int and 0<=p["offset"]<=LIMIT and 0<=p["length"]<=LIMIT and type(p["expected_revision"]) is str and re.fullmatch("[a-f0-9]{64}",p["expected_revision"]),"INVALID_REQUEST","Exact range and source revision required")
    if "data" in p:
        require(type(p["data"]) is str and len(p["data"])<=4*((LIMIT+2)//3),"RESOURCE_LIMIT","Bounded base64 data required")
        try:raw=base64.b64decode(p["data"],validate=True)
        except ValueError as exc:raise Fault("INVALID_REQUEST","Invalid base64 data") from exc
        require(len(raw)<=LIMIT,"RESOURCE_LIMIT","Writeback limited to 65536 bytes")
    return p

def durable(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())

def replace(path,stage,backup,old):
    if os.name=="nt":
        import ctypes
        from ctypes import wintypes
        fn=ctypes.WinDLL("kernel32",use_last_error=True).ReplaceFileW
        fn.argtypes=[wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.DWORD,wintypes.LPVOID,wintypes.LPVOID]
        fn.restype=wintypes.BOOL
        if not fn(str(path),str(stage),str(backup),0,None,None):
            raise Fault("OUTCOME_UNKNOWN","Windows replacement failed; inspect recovery directory before retry")
    else:
        require(old[3].st_uid==os.geteuid() and not old[3].st_mode&(stat.S_ISUID|stat.S_ISGID|stat.S_ISVTX),"ACCESS_DENIED","Only ordinary user-owned files may be replaced")
        if hasattr(os,"listxattr"):require(not os.listxattr(path),"NOT_SUPPORTED","Extended attributes require a qualified replacement adapter")
        durable(backup,old[2]);os.chmod(stage,stat.S_IMODE(old[3].st_mode));os.chown(stage,-1,old[3].st_gid)
        os.replace(stage,path)

def revision(c,p,path,observed):
    # Same Windows metadata revision as the existing F/G snapshot contract.
    # Portable bounded revision on other platforms is explicitly a different scheme.
    s=load_space(c,p["storage_id"])
    root=Path(s["source"])
    rid=path.relative_to(root).as_posix() if root.is_dir() else path.name
    if os.name=="nt":
        from .tasks.G2_T010 import identity as handle_identity,path_identity
        with path.open("rb",buffering=0) as f:
            key=handle_identity(f)
            require(identity(os.fstat(f.fileno()))==observed[0] and path_identity(path)==key,"REVISION_CHANGED","Source changed before version binding")
        value=[s["storage_id"],rid,s["format"],str(path),key]
    else:
        value=["bounded-local-revision/1",s["storage_id"],rid,s["format"],str(path),observed[0],observed[1]]
    return hashlib.sha256(canonical(value)).hexdigest()

def mutate(c,p,op):
    require(c.grant.get("external_rules") is not None and c.grant.get("environment_id"),"ACCESS_DENIED","Owner-signed external mutation policy required")
    require("delegation" not in c.r,"ACCESS_DENIED","Direct signed mutation required")
    create=op=="native.create";need=1 if op=="native.delete" else 4
    path=path_for(c,p,create);old=None if create else sample(path)
    was_owned=False if create else owned(c,path,old)
    check(c.grant["external_rules"],path,need,was_owned,creating=create)
    if old:require(old[1]==p["expected_sha256"],"VERSION_CONFLICT","File content differs from expected SHA-256")
    if op=="native.patch":
        require(revision(c,p,path,old)==p["expected_revision"],"REVISION_CHANGED","Pinned source revision differs")
        require(p["offset"]+p["length"]<=len(old[2]),"OUT_OF_BOUNDS","Patch exceeds source")
    raw=base64.b64decode(p["data"],validate=True) if "data" in p else None
    if op=="native.patch":
        off,n=p["offset"],p["length"]
        raw=old[2][:off]+raw+old[2][off+n:]
        require(len(raw)<=LIMIT,"RESOURCE_LIMIT","Patched file exceeds 65536 bytes")
    # Validate resulting size before allocating recovery state.
    recovery=Path(tempfile.mkdtemp(prefix=".cm-writeback-",dir=path.parent))
    stage=recovery/"new.bin";backup=recovery/"previous.bin"
    durable(recovery/"intent.json",canonical(dict(operation=op,path=str(path),before=old[1] if old else None,
                 after=hashlib.sha256(raw).hexdigest() if raw is not None else None,request_id=c.r["request_id"])))
    if raw is not None:durable(stage,raw)
    if os.name!="nt":
        fd=os.open(recovery,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    # G transaction serializes cooperating mutation callers. Final VU immediately
    # precedes filesystem commit. Other OS writers/revocation races are not atomic.
    vu(c,p,need,False)
    require(path_for(c,p,create)==path,"REVISION_CHANGED","Resource changed before commit")
    if old:
        latest=sample(path);require(latest[:2]==old[:2],"VERSION_CONFLICT","Resource changed before commit")
        check(c.grant["external_rules"],path,need,owned(c,path,latest))
        if op=="native.patch":require(revision(c,p,path,latest)==p["expected_revision"],"REVISION_CHANGED","Pinned revision changed before commit")
    published=False
    try:
        if create:
            os.link(stage,path) # exclusive publication, no overwrite
            published=True
            stage.unlink()      # single link is required for provenance
        elif op in ("native.replace","native.patch"):
            replace(path,stage,backup,old);published=True
        else:
            os.rename(path,backup);published=True # recoverable removal, never recursive
        # Filesystem result must be identified before granting any new provenance.
        schema(c)
        c.db.execute("DELETE FROM external_provenance WHERE path=?",(str(path),))
        if create or op in ("native.replace","native.patch") and was_owned:remember(c,path)
        new_revision=None if raw is None else revision(c,p,path,sample(path))
        if os.name!="nt":
            fd=os.open(path.parent,os.O_RDONLY)
            try:os.fsync(fd)
            finally:os.close(fd)
        durable(recovery/"committed.json",canonical(dict(request_id=c.r["request_id"],state="filesystem-committed")))
        if os.name!="nt":
            fd=os.open(recovery,os.O_RDONLY)
            try:os.fsync(fd)
            finally:os.close(fd)
    except Fault as exc:
        if published:raise Fault("OUTCOME_UNKNOWN","Filesystem published; inspect recovery before retry") from exc
        raise
    except FileExistsError as exc:
        if published:raise Fault("OUTCOME_UNKNOWN","Filesystem published; inspect recovery before retry") from exc
        raise Fault("DESTINATION_EXISTS","Create destination appeared") from exc
    except OSError as exc:raise Fault("OUTCOME_UNKNOWN","Filesystem commit not confirmed; inspect recovery directory") from exc
    c.log("USER_OPERATION",None,phase="WRITEBACK",status="success",operation=op)
    return dict(operation=op,state="quarantined" if op=="native.delete" else "committed",
                sha256=None if raw is None else hashlib.sha256(raw).hexdigest(),recovery=str(recovery),
                agent_created=create or op in ("native.replace","native.patch") and was_owned,
                index_status="REVALIDATION_REQUIRED",previous_revision=p.get("expected_revision"),revision=new_revision)
