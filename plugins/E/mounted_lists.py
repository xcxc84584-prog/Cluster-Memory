"""Private staged GF-mounted List cache. GF document is authoritative."""
import hashlib,json,sqlite3
from contextlib import closing
from pathlib import Path
from common import require
from linker.abc_wire import text_id
from linker.de_file_wire import check_declarations,encode,decode,query,refs
KIND="grammar"
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True)
class MountedLists:
    def __init__(self,path,port,*,fixture=False):
        require(fixture is True,"NOT_READY","Staged List mount only")
        self.path=Path(path)
        require(self.path.name==KIND+"-mount-fixture.sqlite3","INVALID_REQUEST","Fixture cache only")
        self.port=port
        with self.db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS mount(scope TEXT NOT NULL,id TEXT NOT NULL,storage TEXT NOT NULL,resource TEXT NOT NULL,format TEXT NOT NULL,generation INTEGER NOT NULL,PRIMARY KEY(scope,id));
            CREATE TABLE IF NOT EXISTS cache(scope TEXT NOT NULL,id TEXT NOT NULL,identity TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(scope,id),FOREIGN KEY(scope,id) REFERENCES mount(scope,id) ON DELETE CASCADE);
            CREATE TABLE IF NOT EXISTS epoch(scope TEXT NOT NULL,id TEXT NOT NULL,n INTEGER NOT NULL,PRIMARY KEY(scope,id));
            """)
    def db(self):
        db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        db.execute("PRAGMA foreign_keys=ON")
        return closing(db)
    def mount(self,scope,id,storage,resource,fmt,lookup):
        scope,id,storage,fmt=map(text_id,(scope,id,storage,fmt))
        require(type(resource) is str and len(resource)<=4096,"INVALID_REQUEST","Resource selector")
        snap=self.port.read(storage,resource,fmt,KIND)
        doc=check_declarations(snap["document"],lookup)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            require(not db.execute("SELECT 1 FROM mount WHERE scope=? AND id=?",(scope,id)).fetchone(),"INSTANCE_CONFLICT","List ID exists")
            db.execute("INSERT INTO epoch VALUES(?,?,1) ON CONFLICT(scope,id) DO UPDATE SET n=n+1",(scope,id))
            gen=db.execute("SELECT n FROM epoch WHERE scope=? AND id=?",(scope,id)).fetchone()[0]
            db.execute("INSERT INTO mount VALUES(?,?,?,?,?,?)",(scope,id,storage,resource,fmt,gen))
            self._cache(db,scope,id,snap,doc)
            db.commit()
        return {"id":id,"generation":gen,"mode":"read-only","version":snap["version"]}
    def _cache(self,db,scope,id,snap,doc):
        identity=canon({k:snap[k] for k in ("storage","resource","format","binding","version","sha256")})
        db.execute("INSERT INTO cache VALUES(?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET identity=excluded.identity,body=excluded.body",(scope,id,identity,snap["raw"]))
    def read(self,scope,id,lookup):
        scope,id=text_id(scope),text_id(id)
        with self.db() as db:
            row=db.execute("SELECT storage,resource,format,generation FROM mount WHERE scope=? AND id=?",(scope,id)).fetchone()
            old=db.execute("SELECT identity,body FROM cache WHERE scope=? AND id=?",(scope,id)).fetchone()
        require(row is not None,"SPACE_NOT_FOUND","List not mounted")
        # Verify current GF content before serving cached bytes; never fall back on denial.
        try:
            cached=(json.loads(old[0]),old[1]) if old else None
            snap=self.port.read(*row[:3],KIND,cached=cached)
            doc=check_declarations(snap["document"],lookup)
        except BaseException:
            with self.db() as db:
                # Invalidate only the exact cache observation used by this read.
                # A delayed failure must not erase a concurrently verified snapshot.
                if old is not None:
                    db.execute("DELETE FROM cache WHERE scope=? AND id=? AND identity=? AND body=? AND EXISTS(SELECT 1 FROM mount WHERE scope=? AND id=? AND generation=?)",(scope,id,old[0],old[1],scope,id,row[3]))
            raise
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            cur=db.execute("SELECT storage,resource,format,generation FROM mount WHERE scope=? AND id=?",(scope,id)).fetchone()
            require(cur==row,"GENERATION_CONFLICT","Mount changed")
            # Opaque GF revisions cannot be ordered; compare the observed cache
            # under the write lock. Do not publish or return a losing snapshot.
            current=db.execute("SELECT identity,body FROM cache WHERE scope=? AND id=?",(scope,id)).fetchone()
            require(current==old,"CACHE_CONFLICT","Concurrent List refresh; retry")
            self._cache(db,scope,id,snap,doc)
            db.commit()
        return doc
    def query(self,scope,id,key,lookup,mode="EXACT"):
        doc=self.read(scope,id,lookup)
        return {"items":query(doc,key,mode),"authorization":"NOT_EVALUATED","target_identity":"NOT_VERIFIED","staged":True}
    def unmount(self,scope,id):
        scope,id=text_id(scope),text_id(id)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            n=db.execute("DELETE FROM mount WHERE scope=? AND id=?",(scope,id)).rowcount
            db.commit()
        return {"removed":bool(n),"source_modified":False}
