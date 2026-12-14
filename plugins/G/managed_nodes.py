"""G content-addressed metadata node store; offline fixture, no live route."""
import json,sqlite3
from pathlib import Path
from contextlib import contextmanager
from common import require
from linker.abc_wire import revision
from linker.managed_wire import digest
MAX_OBJECT=1<<20
MAX_OBJECTS=131072
MAX_BYTES=128<<20
class Port:
    def __init__(self,c,readonly=False):
        self.c=c;self.readonly=readonly
        self.count,self.total=(None,None) if readonly else c.execute("SELECT count(*),coalesce(sum(length(body)),0) FROM nodes").fetchone()
        self.inserted=0
    def put(self,key,obj):
        require(not self.readonly,"ACCESS_DENIED","Read-only node port")
        revision(key);require(digest(obj)==key,"HASH_MISMATCH","Object digest")
        body=json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
        require(len(body)<=MAX_OBJECT,"RESOURCE_LIMIT","Node object budget")
        old=self.c.execute("SELECT body FROM nodes WHERE id=?",(key,)).fetchone()
        if old:
            require(old[0]==body,"HASH_MISMATCH","Existing object corrupt");return
        require(self.count<MAX_OBJECTS and len(body)<=MAX_BYTES-self.total,"RESOURCE_LIMIT","Node store quota")
        self.c.execute("INSERT INTO nodes VALUES(?,?)",(key,body))
        self.count+=1;self.total+=len(body);self.inserted+=1
    def get(self,key):
        revision(key)
        row=self.c.execute("SELECT body FROM nodes WHERE id=?",(key,)).fetchone()
        require(row is not None,"MAPPING_UNAVAILABLE","Node not found")
        require(len(row[0])<=MAX_OBJECT,"RESOURCE_LIMIT","Node object budget")
        from common import Fault
        try:obj=json.loads(row[0])
        except (ValueError,UnicodeError) as e:raise Fault("HASH_MISMATCH","Malformed stored node") from e
        require(digest(obj)==key,"HASH_MISMATCH","Stored node corrupt")
        return obj
class NodeStore:
    def __init__(self,root):
        self.path=Path(root)/"managed-tree-fixture.sqlite3"
        require(self.path.parent.is_dir(),"INVALID_REQUEST","Fixture directory required")
        c=self.connect()
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,body BLOB NOT NULL)")
        finally:c.close()
    def connect(self):
        c=sqlite3.connect(self.path,timeout=2,isolation_level=None)
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA cache_size=-4096")
        return c
    @contextmanager
    def session(self,write=False):
        c=self.connect()
        try:
            c.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if not write:c.execute("PRAGMA query_only=ON")
            port=Port(c);yield port
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:c.execute("ROLLBACK")
            raise
        finally:c.close()
