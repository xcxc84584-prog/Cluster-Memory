"""Staged DE->FG adapter. Calls existing CLI/Linker only; no direct source I/O.
Caller owns the environment and authorization. Not registered as a public route.
"""
import hashlib,json,subprocess,sys,tempfile
from pathlib import Path
from common import Fault,require
from linker.abc_wire import text_id,revision
from linker.de_file_wire import MAX_BYTES,decode

MAX_MOUNT_BYTES=min(MAX_BYTES,1024*1024)
CV="unicode-codepoint/1"
def cli_runner(cwd,env):
    def call(*args):
        q=subprocess.run([sys.executable,str(Path(cwd)/"cm.py"),*args],cwd=cwd,env=env,
                         capture_output=True,text=True,encoding="utf8",timeout=120)
        try:r=json.loads(q.stdout)
        except ValueError as e:raise Fault("PROTOCOL_ERROR","Invalid GF response") from e
        require(q.returncode==0 and "result" in r,r.get("code","GF_FAILED"),"GF operation failed")
        return r["result"]
    return call

class MountPort:
    def __init__(self,call,*,fixture=False):
        require(fixture is True,"NOT_READY","Staged GF port only")
        self.call=call
    def binding(self,fmt):
        rows=self.call("f","binding","list")["bindings"]
        matches=[x for x in rows if x["format_ref"]==fmt and x["coordinate_version"]==CV]
        require(len(matches)==1,"NO_FUNCTION","Explicit UTF-8 binding required")
        r=matches[0]
        require(r["function_id"]=="utf8@1.0.0","UNSUPPORTED_TARGET","UTF-8 List binding required")
        return text_id(r["binding_token"])
    def verify(self,storage,resource,fmt,n):
        r=self.call("f","range-verify","--id",storage,"--resource",resource,"--format",fmt,"--offset","0","--length",str(n))
        require(r.get("verified") is True and r["storage_id"]==storage and r["format_ref"]==fmt and r["offset"]==0 and r["bytes"]==n,"PROTOCOL_ERROR","Invalid verified range")
        require(type(r["size"]) is int and 0<=r["size"]<=MAX_MOUNT_BYTES,"RESOURCE_LIMIT","Mounted List fixture size")
        revision(r["revision"]);revision(r["sha256"])
        return r
    def read(self,storage,resource,fmt,kind,*,cached=None):
        storage=text_id(storage)
        require(type(resource) is str and len(resource)<=4096,"INVALID_REQUEST","Resource selector")
        fmt=text_id(fmt)
        token=self.binding(fmt)
        meta=self.verify(storage,resource,fmt,0)
        n=meta["size"]
        expected=self.verify(storage,resource,fmt,n)
        def identity(r):return tuple(r[k] for k in ("storage_id","resource_id","format_ref","revision","size"))
        require(identity(meta)==identity(expected),"REVISION_CHANGED","List changed before transfer")
        info=dict(storage=storage,resource=expected["resource_id"],format=fmt,binding=token,version=expected["revision"],sha256=expected["sha256"])
        if cached is not None:
            ci,raw=cached
            if ci==info and type(raw) is bytes and len(raw)==n and hashlib.sha256(raw).hexdigest()==info["sha256"]:
                require(self.binding(fmt)==token,"REVISION_CHANGED","Binding changed")
                return dict(info,document=decode(raw,kind),raw=raw,cache_hit=True)
        with tempfile.TemporaryDirectory(prefix="de-gf-") as tmp:
            out=Path(tmp)/"list.bin"
            self.call("g","native","stream","--id",storage,"--resource",resource,"--offset","0","--length",str(n),"--out",str(out))
            with out.open("rb") as f:raw=f.read(MAX_MOUNT_BYTES+1)
        require(len(raw)==n and hashlib.sha256(raw).hexdigest()==expected["sha256"],"INTEGRITY_ERROR","GF transfer mismatch")
        after=self.verify(storage,resource,fmt,n)
        require(identity(after)==identity(expected) and after["sha256"]==expected["sha256"] and self.binding(fmt)==token,"REVISION_CHANGED","List or binding changed during transfer")
        return dict(info,document=decode(raw,kind),raw=raw,cache_hit=False)
