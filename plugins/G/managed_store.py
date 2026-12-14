"""G private managed fixture store. Separate SQLite WAL, no production route.
Caller-supplied fixture roots/receipts are NOT authenticated permits.
"""
import hashlib,json,sqlite3
from contextlib import contextmanager
from pathlib import Path
from common import Fault,require
from linker.abc_wire import revision,text_id
from linker.managed_wire import manifest,extent,digest,number,MAX_BLOB,MAX_STORE,MAX_RECORDS

class Store:
    def __init__(self,root):
        self.path=Path(root)/"managed-fixture.sqlite3"
        require(self.path.parent.is_dir(),"INVALID_REQUEST","Fixture directory required")
        with self.db() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript("""
            CREATE TABLE IF NOT EXISTS blob(id TEXT PRIMARY KEY, data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS versions(s TEXT,f TEXT,v TEXT,body TEXT NOT NULL,PRIMARY KEY(s,f,v));
            CREATE TABLE IF NOT EXISTS head(s TEXT,f TEXT,v TEXT,i INTEGER,p INTEGER,PRIMARY KEY(s,f));
            CREATE TABLE IF NOT EXISTS receipt(op TEXT PRIMARY KEY,command TEXT NOT NULL,s TEXT,f TEXT,v TEXT);
            """)
    @contextmanager
    def db(self):
        c=sqlite3.connect(self.path,timeout=2,isolation_level=None)
        try:
            c.execute("PRAGMA synchronous=FULL")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA cache_size=-4096")
            yield c
        finally:c.close()
    @contextmanager
    def tx(self):
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except BaseException:
                if c.in_transaction:c.execute("ROLLBACK")
                raise
    def stage(self,data,expected):
        revision(expected)
        require(type(data) is bytes and 0<len(data)<=MAX_BLOB,"RESOURCE_LIMIT","Fixture blob size")
        require(hashlib.sha256(data).hexdigest()==expected,"HASH_MISMATCH","Blob digest mismatch")
        with self.tx() as c:
            old=c.execute("SELECT data FROM blob WHERE id=?",(expected,)).fetchone()
            if old:
                require(old[0]==data,"HASH_MISMATCH","Stored blob differs")
            else:
                n,b=c.execute("SELECT count(*),coalesce(sum(length(data)),0) FROM blob").fetchone()
                require(n<MAX_RECORDS and len(data)<=MAX_STORE-b,"RESOURCE_LIMIT","Fixture blob quota")
                c.execute("INSERT INTO blob VALUES(?,?)",(expected,data))
        return dict(blob=expected,bytes=len(data),sealed=True)
    def _blob(self,c,id):
        r=c.execute("SELECT data FROM blob WHERE id=?",(id,)).fetchone()
        require(r is not None,"BLOB_MISSING","Sealed blob missing")
        data=r[0]
        require(hashlib.sha256(data).hexdigest()==id,"HASH_MISMATCH","Stored blob corrupt")
        return data
    def _get(self,c,s,f,v=None):
        if v is None:
            h=c.execute("SELECT v FROM head WHERE s=? AND f=?",(s,f)).fetchone()
            if h is None:return None
            v=h[0]
        row=c.execute("SELECT body FROM versions WHERE s=? AND f=? AND v=?",(s,f,v)).fetchone()
        require(row is not None,"MAPPING_UNAVAILABLE","Committed version missing")
        return manifest(json.loads(row[0]))
    def inspect(self,s,f,v=None):
        text_id(s);text_id(f)
        if v is not None:revision(v)
        with self.db() as c:return self._get(c,s,f,v)
    def status(self,op):
        text_id(op)
        with self.db() as c:
            r=c.execute("SELECT s,f,v FROM receipt WHERE op=?",(op,)).fetchone()
            return dict(status="COMMITTED",manifest=self._get(c,*r)) if r else dict(status="UNKNOWN")
    def commit(self,m,expected,hook=None):
        # Hook is local fault injection only; not a wire parameter.
        manifest(m);s,f,v,op=(m[k] for k in ("S","F","V","operation_id"))
        require(expected is None or type(expected) is dict and set(expected)=={"V","I","P"},"INVALID_REQUEST","Invalid expected CAS")
        if expected is not None:
            revision(expected["V"]); number(expected["I"]);number(expected["P"])
        cmd=digest([m,expected])
        with self.tx() as c:
            prev=c.execute("SELECT command,s,f,v FROM receipt WHERE op=?",(op,)).fetchone()
            if prev:
                require(prev[0]==cmd,"OPERATION_CONFLICT","Operation ID reused")
                return dict(status="COMMITTED",manifest=self._get(c,*prev[1:]),replayed=True)
            head=c.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(s,f)).fetchone()
            if head is None:
                require(expected is None and m["parentV"] is None and m["I"]==0 and m["P"]==0 and m["valid"],"VERSION_CONFLICT","Initial manifest mismatch")
            else:
                require(expected is not None and head==(expected["V"],number(expected["I"]),number(expected["P"])),"VERSION_CONFLICT","Head CAS mismatch")
                old=self._get(c,s,f,head[0])
                require(old["valid"] and m["parentV"]==head[0] and m["I"]==head[1]+1 and m["P"]==head[2] and m["V"]!=head[0] and m["policy_root"]==old["policy_root"] and m["binding_token"]==old["binding_token"],"VERSION_CONFLICT","Invalid content transition")
            require(c.execute("SELECT count(*) FROM versions").fetchone()[0]<MAX_RECORDS,"RESOURCE_LIMIT","Fixture version quota")
            require(c.execute("SELECT 1 FROM versions WHERE s=? AND f=? AND v=?",(s,f,v)).fetchone() is None,"VERSION_CONFLICT","Revision reused")
            sizes={}
            for e in m["extents"]:
                e=extent(e); b=e["blob"]
                if b not in sizes:sizes[b]=len(self._blob(c,b))
                require(e["blob_offset"]+e["length"]<=sizes[b],"OUT_OF_BOUNDS","Extent exceeds sealed blob")
            require(sum(e["length"] for e in m["extents"])==m["size"],"INVALID_REQUEST","Manifest size mismatch")
            body=json.dumps(m,sort_keys=True,separators=(",",":"),ensure_ascii=True)
            c.execute("INSERT INTO versions VALUES(?,?,?,?)",(s,f,v,body))
            c.execute("INSERT INTO head VALUES(?,?,?,?,?) ON CONFLICT(s,f) DO UPDATE SET v=excluded.v,i=excluded.i,p=excluded.p",(s,f,v,m["I"],m["P"]))
            c.execute("INSERT INTO receipt VALUES(?,?,?,?,?)",(op,cmd,s,f,v))
            if hook:hook("before_commit")
        if hook:hook("after_commit")
        return dict(status="COMMITTED",manifest=m,replayed=False)
    def read(self,s,f,v,offset,length):
        text_id(s);text_id(f);revision(v)
        offset=number(offset);length=number(length)
        require(length<=MAX_BLOB,"RESOURCE_LIMIT","Fixture read budget")
        with self.db() as c:
            m=self._get(c,s,f,v)
            require(m["valid"],"RESOURCE_INVALID","Resource deleted")
            require(offset<=m["size"] and length<=m["size"]-offset,"OUT_OF_BOUNDS","Read range")
            out=bytearray();pos=0;end=offset+length
            for e in m["extents"]:
                n=e["length"];a=max(pos,offset);b=min(pos+n,end)
                if a<b:
                    data=self._blob(c,e["blob"]);k=e["blob_offset"]+a-pos
                    out.extend(data[k:k+b-a])
                pos+=n
                if pos>=end:break
            require(len(out)==length,"HASH_MISMATCH","Incomplete read")
            return bytes(out)
