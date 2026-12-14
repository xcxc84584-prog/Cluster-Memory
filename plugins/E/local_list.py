"""Private local-list fixture. Agent-authored data, never live authorization."""
import os,re,tempfile
from pathlib import Path
from common import require
from linker.de_file_wire import CONTRACT,MAX_BYTES,encode,decode,check_declarations,query

KIND="grammar"

class LocalList:
    def __init__(self,root,*,fixture=False):
        require(fixture is True,"NOT_READY","Only isolated local-list fixture is enabled")
        self.root=Path(root).resolve(strict=True)
        require(self.root.is_dir(),"INVALID_REQUEST","Local list root must be a directory")
    def path(self,name):
        require(type(name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}",name) is not None,"INVALID_REQUEST","Invalid local list name")
        path=self.root/(name+"."+KIND+".json")
        require(not path.is_symlink(),"INVALID_REQUEST","Symbolic link rejected")
        return path
    def save(self,name,items,lookup):
        path=self.path(name)
        doc=dict(contract=CONTRACT,kind=KIND,items=items)
        raw=encode(doc,KIND)
        check_declarations(decode(raw,KIND),lookup)
        # Same-directory atomic replacement. Fixture last-writer-wins; not a CAS API.
        fd,tmp=tempfile.mkstemp(prefix=".de-",suffix=".tmp",dir=self.root)
        try:
            with os.fdopen(fd,"wb") as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:
            if os.path.exists(tmp):os.unlink(tmp)
        return {"name":name,"kind":KIND,"bytes":len(raw),"staged":True}
    def load(self,name,lookup):
        with self.path(name).open("rb") as f:raw=f.read(MAX_BYTES+1)
        return check_declarations(decode(raw,KIND),lookup)
    def query(self,name,key,lookup,mode="EXACT"):
        doc=self.load(name,lookup)
        return {"items":query(doc,key,mode),"authorization":"NOT_EVALUATED","source_identity":"NOT_VERIFIED","staged":True}
