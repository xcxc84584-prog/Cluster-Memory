"""Private stdin spool. Only a signed opaque descriptor travels over JSON."""
import hashlib, secrets, os
from contextlib import contextmanager
from common import state_dir, require

BLOCK=4<<20

def copy(source, sink=None, count=None, outer=None):
    h=hashlib.sha256()
    size=0
    while count is None or size<count:
        block=source.read(BLOCK if count is None else min(BLOCK,count-size))
        if not block:break
        h.update(block)
        if outer is not None:outer.update(block)
        if sink is not None:sink.write(block)
        size+=len(block)
    require(count is None or size==count,"REVISION_CHANGED","Unexpected end of input")
    return size,h.hexdigest()

@contextmanager
def stage(source):
    folder=state_dir()/"write-streams"
    folder.mkdir(mode=0o700,exist_ok=True)
    token=secrets.token_hex(32)
    path=folder/token
    fd=os.open(path,os.O_WRONLY|os.O_EXCL|os.O_CREAT,0o600)
    try:
        with os.fdopen(fd,"wb") as out:
            size,digest=copy(source,out)
        yield dict(stream=token,size=size,sha256=digest)
    finally:
        path.unlink(missing_ok=True)

@contextmanager
def resume_lock(path):
    """OS lease is released even when a producer is killed."""
    from common import Fault
    with path.open("a+b") as lock:
        try:
            if os.name=="nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:
            raise Fault("STREAM_BUSY","Another writer owns this transfer") from exc
        yield

def submit(source,op,p,session,send):
    """Resume only private input staging. Never replay a dispatched mutation."""
    import re,json,stat
    from common import Fault
    digest=p.pop("resume_sha256",None)
    total=p.pop("resume_size",None)
    offset=p.pop("resume_offset",None)
    if digest is None and total is None and offset is None:
        with stage(source) as descriptor:
            return send("G",op,dict(p,data=descriptor),session=session)
    require(type(digest) is str and re.fullmatch("[0-9a-f]{64}",digest)
            and type(total) is int and type(offset) is int and 0<=offset<=total<2**63,
            "INVALID_REQUEST","Provide --resume-size, --resume-sha256 and --resume-offset")
    root=state_dir()/"write-streams"
    root.mkdir(mode=0o700,exist_ok=True)
    identity=json.dumps([op,p,total,digest],sort_keys=True,separators=(",",":")).encode()
    key=hashlib.sha256(identity).hexdigest()
    part=root/(key+".part")
    with resume_lock(root/(key+".lock")):
        if os.path.lexists(part):
            st=part.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not getattr(st,"st_file_attributes",0)&0x400,
                    "INVALID_RESOURCE","Invalid partial stream")
        fd=os.open(part,os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0),0o600)
        with os.fdopen(fd,"r+b") as stream:
            have=stream.seek(0,os.SEEK_END)
            if have!=offset:
                raise Fault("OFFSET_CONFLICT",f"Resume input at byte {have}")
            try:
                while have<total:
                    block=source.read(min(BLOCK,total-have))
                    if not block:break
                    stream.write(block)
                    have+=len(block)
                require(not source.read(1),"OUT_OF_BOUNDS","Extra bytes after declared stream size")
                stream.flush()
                os.fsync(fd)
            except BaseException:
                stream.truncate(offset)
                raise
            if have<total:
                return dict(state="staged",next_offset=have,size=total,committed=False)
            stream.seek(0)
            verified=copy(stream)==(total,digest)
        if not verified:
            part.unlink()
            raise Fault("HASH_MISMATCH","Discarded invalid input; restart at offset zero")
        # A random single-use name prevents a later session from automatically
        # re-dispatching this transfer if the original outcome is unknown.
        token=secrets.token_hex(32)
        ready=root/token
        part.rename(ready)
        try:
            descriptor=dict(stream=token,size=total,sha256=digest)
            return send("G",op,dict(p,data=descriptor),session=session)
        finally:
            ready.unlink(missing_ok=True)
