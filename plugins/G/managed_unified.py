"""G unified managed fixture database. Single SQLite transaction, not a live API.
Injected F planner is trusted test code only, not a real authorization boundary.
"""
import hashlib,json,sqlite3
from contextlib import contextmanager
from pathlib import Path
from common import Fault,require
from linker.abc_wire import exact,revision,text_id
from linker.managed_wire import digest,number,MAX_BLOB,MAX_STORE,MAX_RECORDS,MAX_SIZE
from .managed_nodes import Port
class Unified:
    def __init__(self,root):
        self.path=Path(root)/"managed-unified-fixture.sqlite3"
        require(self.path.parent.is_dir(),"INVALID_REQUEST","Fixture directory required")
        with self.db() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript("""
            CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY,data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS versions(s TEXT,f TEXT,v TEXT,body TEXT NOT NULL,PRIMARY KEY(s,f,v));
            CREATE TABLE IF NOT EXISTS head(s TEXT,f TEXT,v TEXT,i INTEGER,p INTEGER,PRIMARY KEY(s,f));
            CREATE TABLE IF NOT EXISTS receipts(op TEXT PRIMARY KEY,cmd TEXT NOT NULL,s TEXT,f TEXT,v TEXT);
            """)
    @contextmanager
    def db(self,write=False):
        c=sqlite3.connect(self.path,timeout=2,isolation_level=None)
        try:
            c.execute("PRAGMA synchronous=FULL");c.execute("PRAGMA cache_size=-4096")
            if write:c.execute("BEGIN IMMEDIATE")
            yield c
            if write:c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:c.execute("ROLLBACK")
            raise
        finally:c.close()
    def _get(self,c,s,f,v=None):
        if v is None:
            h=c.execute("SELECT v FROM head WHERE s=? AND f=?",(s,f)).fetchone()
            if not h:return None
            v=h[0]
        row=c.execute("SELECT body FROM versions WHERE s=? AND f=? AND v=?",(s,f,v)).fetchone()
        require(row is not None,"MAPPING_UNAVAILABLE","Version missing")
        m=json.loads(row[0])
        require(m["S"]==s and m["F"]==f and m["V"]==v and
                digest({k:x for k,x in m.items() if k!="digest"})==m["digest"],"HASH_MISMATCH","Version digest")
        return m
    def inspect(self,s,f,v=None):
        text_id(s);text_id(f)
        if v is not None:revision(v)
        with self.db() as c:return self._get(c,s,f,v)
    def status(self,op):
        text_id(op)
        with self.db() as c:
            row=c.execute("SELECT s,f,v FROM receipts WHERE op=?",(op,)).fetchone()
            return dict(status="COMMITTED",manifest=self._get(c,*row)) if row else dict(status="UNKNOWN")
    def _stage(self,c,data,h):
        if not data:return
        row=c.execute("SELECT data FROM blobs WHERE id=?",(h,)).fetchone()
        if row:
            require(row[0]==data,"HASH_MISMATCH","Stored blob corrupt");return
        n,b=c.execute("SELECT count(*),coalesce(sum(length(data)),0) FROM blobs").fetchone()
        require(n<MAX_RECORDS and len(data)<=MAX_STORE-b,"RESOURCE_LIMIT","Blob fixture quota")
        c.execute("INSERT INTO blobs VALUES(?,?)",(h,data))
    def edit(self,command,data,planner,hook=None,guard=None):
        exact(command,("S","F","operation_id","expected","p","d","bytes","blob"),("ranges",))
        s,f,op=(text_id(command[k]) for k in ("S","F","operation_id"))
        expected=command["expected"]
        if expected is not None:
            exact(expected,("V","I","P"));revision(expected["V"]);number(expected["I"]);number(expected["P"])
        p,d,n=(number(command[k]) for k in ("p","d","bytes"))
        require(type(data) is bytes and n==len(data) and n<=MAX_BLOB,"RESOURCE_LIMIT","Fixture payload length")
        h=hashlib.sha256(data).hexdigest() if data else None
        require(command["blob"]==h,"HASH_MISMATCH","Payload hash")
        cmd=digest(command)
        with self.db(True) as c:
            if guard:guard(c,"enter")
            row=c.execute("SELECT cmd,s,f,v FROM receipts WHERE op=?",(op,)).fetchone()
            if row:
                require(row[0]==cmd,"OPERATION_CONFLICT","Operation ID reused")
                return dict(status="COMMITTED",manifest=self._get(c,*row[1:]),replayed=True)
            old=self._get(c,s,f)
            if old:
                require(expected is not None and (expected["V"],number(expected["I"]),number(expected["P"]))==(old["V"],old["I"],old["P"]),"VERSION_CONFLICT","Head CAS")
                require(p<=old["size"] and d<=old["size"]-p,"OUT_OF_BOUNDS","Edit range")
            else:require(expected is None and p==d==0,"VERSION_CONFLICT","Initial CAS")
            if "ranges" in command:
                require(getattr(planner,"supports_multi_delete",False) is True,"UNSUPPORTED_OPERATION","Multi-delete planner required")
                from linker.abc_multi_wire import ranges
                require(old is not None and n==0 and h is None,"INVALID_REQUEST","Multi-delete only")
                rr=ranges(command["ranges"],old["size"])
                require(p==rr[0][0] and d==sum(b-a for a,b in rr),"INVALID_REQUEST","Multi-delete geometry")
            size=(old["size"] if old else 0)-d+n
            require(size<=MAX_SIZE,"RESOURCE_LIMIT","Logical size")
            require(c.execute("SELECT count(*) FROM versions").fetchone()[0]<MAX_RECORDS,"RESOURCE_LIMIT","Version quota")
            origin=old["next_origin"] if old else 1
            require(origin<2**53-1,"RESOURCE_LIMIT","Origin exhausted")
            self._stage(c,data,h)
            port=Port(c)
            out=planner(port,old,dict(command),origin)
            exact(out,("root","index","size","leaves"))
            require(out["size"]==size,"INVALID_REQUEST","Plan size mismatch")
            idx=port.get(out["index"])
            require(idx.get("kind") in ("origin-index/1","origin-index/2") and idx.get("root")==out["root"],"HASH_MISMATCH","Index root mismatch")
            if out["root"] is None:require(size==0 and out["leaves"]==0,"INVALID_REQUEST","Empty root")
            else:
                node=port.get(out["root"])
                require(node["bytes"]==size and node["leaves"]==out["leaves"],"HASH_MISMATCH","Root summary")
            m=dict(S=s,F=f,V=digest([s,f,cmd]),I=old["I"]+1 if old else 0,P=old["P"] if old else 0,
                   parentV=old["V"] if old else None,operation_id=op,next_origin=origin+int(bool(n)),**out)
            m["digest"]=digest(m)
            c.execute("INSERT INTO versions VALUES(?,?,?,?)",(s,f,m["V"],json.dumps(m,sort_keys=True)))
            c.execute("INSERT INTO head VALUES(?,?,?,?,?) ON CONFLICT(s,f) DO UPDATE SET v=excluded.v,i=excluded.i,p=excluded.p",(s,f,m["V"],m["I"],m["P"]))
            c.execute("INSERT INTO receipts VALUES(?,?,?,?,?)",(op,cmd,s,f,m["V"]))
            if hook:hook("before_commit")
            if guard:guard(c,"publish")
        if hook:hook("after_commit")
        return dict(status="COMMITTED",manifest=m,replayed=False)
    def read(self,s,f,v,p,n,resolver):
        text_id(s);text_id(f);revision(v);p,n=number(p),number(n)
        require(n<=MAX_BLOB,"RESOURCE_LIMIT","Read budget")
        with self.db() as c:
            c.execute("BEGIN");c.execute("PRAGMA query_only=ON")
            m=self._get(c,s,f,v)
            require(p<=m["size"] and n<=m["size"]-p,"OUT_OF_BOUNDS","Read range")
            out=bytearray()
            for e in resolver(Port(c),m,p,p+n):
                from linker.managed_wire import extent
                e=extent(e)
                row=c.execute("SELECT data FROM blobs WHERE id=?",(e["blob"],)).fetchone()
                require(row is not None and hashlib.sha256(row[0]).hexdigest()==e["blob"],"HASH_MISMATCH","Blob unavailable or corrupt")
                off=e["blob_offset"];end=off+e["length"]
                require(end<=len(row[0]) and len(out)+e["length"]<=n,"OUT_OF_BOUNDS","Extent range")
                out.extend(row[0][off:end])
            require(len(out)==n,"HASH_MISMATCH","Incomplete reconstruction")
            return bytes(out)
