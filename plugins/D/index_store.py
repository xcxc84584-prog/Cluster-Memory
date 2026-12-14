"""Private SQLite index repository. Authorized declaration mode is opt-in.
Instances and C identity evidence remain isolated fixtures only.
"""
import hashlib,json,sqlite3
from contextlib import contextmanager
from pathlib import Path
from common import require
from linker.abc_wire import text_id,u64
from linker.de_wire import tag_instance,grammar_instance,element,declaration_ref,match

PLUGIN = "D"
def canon(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)
def digest(x): return hashlib.sha256(canon(x).encode()).hexdigest()
def resource(e):
    p=e["point"] if e["kind"]=="coordinate" else e["start"]
    return p["S"],p["F"],p["V"]
def count(x): return int(u64(x,1))

SCHEMA="""
CREATE TABLE IF NOT EXISTS meta(plugin TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS decl_head(
 scope TEXT NOT NULL,id TEXT NOT NULL,name TEXT NOT NULL,rev INTEGER NOT NULL,
 PRIMARY KEY(scope,id),UNIQUE(scope,name));
CREATE TABLE IF NOT EXISTS declaration(
 scope TEXT NOT NULL,id TEXT NOT NULL,rev INTEGER NOT NULL,name TEXT NOT NULL,
 description TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('ACTIVE','RETIRED','REVOKED')),
 PRIMARY KEY(scope,id,rev),FOREIGN KEY(scope,id) REFERENCES decl_head(scope,id));
CREATE TABLE IF NOT EXISTS instance(
 scope TEXT NOT NULL,id TEXT NOT NULL,gen INTEGER NOT NULL,body TEXT NOT NULL,
 PRIMARY KEY(scope,id));
CREATE TABLE IF NOT EXISTS refs(
 scope TEXT NOT NULL,iid TEXT NOT NULL,did TEXT NOT NULL,rev INTEGER NOT NULL,
 PRIMARY KEY(scope,iid,did,rev),
 FOREIGN KEY(scope,iid) REFERENCES instance(scope,id) ON DELETE CASCADE,
 FOREIGN KEY(scope,did,rev) REFERENCES declaration(scope,id,rev));
CREATE INDEX IF NOT EXISTS forward_tag ON refs(scope,did,rev,iid);
CREATE TABLE IF NOT EXISTS coord(
 scope TEXT NOT NULL,iid TEXT NOT NULL,role TEXT NOT NULL,dataid TEXT NOT NULL,
 storage TEXT NOT NULL,file TEXT NOT NULL,version TEXT NOT NULL,element TEXT NOT NULL,
 PRIMARY KEY(scope,iid,role,dataid),
 FOREIGN KEY(scope,iid) REFERENCES instance(scope,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS forward_key ON coord(scope,role,element,iid);
CREATE INDEX IF NOT EXISTS reverse_resource ON coord(scope,storage,file,version,iid,role,dataid);
CREATE TABLE IF NOT EXISTS receipt(
 scope TEXT NOT NULL,op TEXT NOT NULL,digest TEXT NOT NULL,result TEXT NOT NULL,
 PRIMARY KEY(scope,op));
CREATE TABLE IF NOT EXISTS tombstone(
 scope TEXT NOT NULL,iid TEXT NOT NULL,gen INTEGER NOT NULL,PRIMARY KEY(scope,iid));
"""
class IndexStore:
    def __init__(self,path,*,fixture=False,declaration_fence=None):
        require((fixture is True and declaration_fence is None) or
                (fixture is False and callable(declaration_fence)),"NOT_READY","Explicit fixture or authorized declaration store required")
        self.path=Path(path)
        self.declaration_fence=declaration_fence
        expected=PLUGIN+("-fixture.sqlite3" if fixture else "-declarations.sqlite3")
        require(self.path.name==expected,"INVALID_REQUEST","Explicit store filename required")
        if declaration_fence is not None:declaration_fence()
        with self.db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            rows=db.execute("SELECT plugin FROM meta").fetchall()
            require(not rows or [r[0] for r in rows]==[PLUGIN],"INVALID_REQUEST","Wrong plugin store")
            db.execute("INSERT OR IGNORE INTO meta VALUES(?)",(PLUGIN,))
            db.commit()
    @contextmanager
    def db(self):
        db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:db.close()
    def mutate(self,scope,op,action,payload,fn):
        scope,op=text_id(scope),text_id(op)
        sig=digest([PLUGIN,action,payload])
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                old=db.execute("SELECT digest,result FROM receipt WHERE scope=? AND op=?",(scope,op)).fetchone()
                if old:
                    require(old[0]==sig,"OPERATION_CONFLICT","Operation ID reused")
                    result=json.loads(old[1])
                else:
                    if self.declaration_fence is not None:
                        from linker.de_metadata_wire import MAX_RECEIPTS,MAX_DECLARATIONS
                        require(db.execute("SELECT count(*) FROM receipt").fetchone()[0]<MAX_RECEIPTS,"RESOURCE_LIMIT","Declaration receipt budget")
                        if action in ("declare","revise"):
                            require(db.execute("SELECT count(*) FROM declaration").fetchone()[0]<MAX_DECLARATIONS,"RESOURCE_LIMIT","Declaration revision budget")
                    result=fn(db)
                    db.execute("INSERT INTO receipt VALUES(?,?,?,?)",(scope,op,sig,canon(result)))
                if self.declaration_fence is not None:self.declaration_fence()
                db.commit()
                return result
            except BaseException:
                db.rollback();raise
    def declare(self,scope,op,did,name,description):
        did,name=text_id(did),text_id(name)
        require(type(description) is str and len(description)<=8192,"INVALID_REQUEST","Description exceeds bound")
        def run(db):
            require(not db.execute("SELECT 1 FROM decl_head WHERE scope=? AND (id=? OR name=?)",(scope,did,name)).fetchone(),"DECLARATION_CONFLICT","Declaration exists")
            db.execute("INSERT INTO decl_head VALUES(?,?,?,1)",(scope,did,name))
            db.execute("INSERT INTO declaration VALUES(?,?,1,?,?,'ACTIVE')",(scope,did,name,description))
            return {"id":did,"revision":1}
        return self.mutate(scope,op,"declare",[did,name,description],run)
    def revise(self,scope,op,did,expected,description):
        did=text_id(did);expected=count(expected)
        require(type(description) is str and len(description)<=8192,"INVALID_REQUEST","Description exceeds bound")
        def run(db):
            head=db.execute("SELECT name,rev FROM decl_head WHERE scope=? AND id=?",(scope,did)).fetchone()
            require(head and head[1]==expected,"REVISION_CONFLICT","Head revision changed")
            old=db.execute("SELECT state FROM declaration WHERE scope=? AND id=? AND rev=?",(scope,did,expected)).fetchone()
            require(old and old[0]=="ACTIVE","DECLARATION_INACTIVE","Head not active")
            rev=expected+1
            require(rev<2**53,"RESOURCE_LIMIT","Revision exhausted")
            db.execute("UPDATE declaration SET state='RETIRED' WHERE scope=? AND id=? AND rev=?",(scope,did,expected))
            db.execute("INSERT INTO declaration VALUES(?,?,?,?,?,'ACTIVE')",(scope,did,rev,head[0],description))
            db.execute("UPDATE decl_head SET rev=? WHERE scope=? AND id=?",(rev,scope,did))
            return {"id":did,"revision":rev}
        return self.mutate(scope,op,"revise",[did,expected,description],run)
    def deactivate(self,scope,op,ref,state):
        ref=declaration_ref(ref);rev=count(ref["revision"])
        require(state in ("RETIRED","REVOKED"),"INVALID_REQUEST","Invalid transition")
        def run(db):
            old=db.execute("SELECT state FROM declaration WHERE scope=? AND id=? AND rev=?",(scope,ref["id"],rev)).fetchone()
            require(old and (old[0]=="ACTIVE" or (old[0]=="RETIRED" and state=="REVOKED")),"DECLARATION_INACTIVE","Invalid transition")
            db.execute("UPDATE declaration SET state=? WHERE scope=? AND id=? AND rev=?",(state,scope,ref["id"],rev))
            return {"id":ref["id"],"revision":rev,"state":state}
        return self.mutate(scope,op,"deactivate",[ref,state],run)
    def declarations(self,scope,after="",limit=100):
        scope=text_id(scope);limit=self.limit(limit)
        with self.db() as db:
            rows=db.execute("SELECT id,rev,name,description,state FROM declaration WHERE scope=? AND id>? ORDER BY id,rev LIMIT ?",(scope,after,limit+1)).fetchall()
            # No partial identifier group: use a composite cursor in a future public route.
            require(len(rows)<=limit,"RESOURCE_LIMIT","Declaration page requires composite cursor")
            return [dict(zip(("id","revision","name","description","state"),r)) for r in rows]
    def declaration_page(self,scope,after=None,limit=8):
        from linker.de_metadata_wire import PAGE_MAX
        scope=text_id(scope)
        require(type(limit) is int and 1<=limit<=PAGE_MAX,"RESOURCE_LIMIT","Declaration page")
        cursor=declaration_ref(after) if after is not None else None
        did,rev=(cursor["id"],count(cursor["revision"])) if cursor else ("",0)
        require(rev<2**53,"INVALID_REQUEST","Cursor revision")
        with self.db() as db:
            db.execute("BEGIN")
            rows=db.execute("SELECT id,rev,name,description,state FROM declaration WHERE scope=? AND (id>? OR (id=? AND rev>?)) ORDER BY id,rev LIMIT ?",(scope,did,did,rev,limit+1)).fetchall()
            result=[dict(zip(("id","revision","name","description","state"),r)) for r in rows[:limit]]
            if self.declaration_fence is not None:self.declaration_fence()
            return dict(items=result,next=dict(id=rows[limit-1][0],revision=rows[limit-1][1]) if len(rows)>limit else None)
    @staticmethod
    def limit(v):
        require(type(v) is int and 1<=v<=256,"RESOURCE_LIMIT","Page size")
        return v
    def refs(self,body):
        refs=[body["declaration"]] if PLUGIN=="D" else [x["declaration"] for x in body["describe"]]
        return sorted({(x["id"],count(x["revision"])) for x in refs})
    def put(self,scope,op,iid,body,expected=None):
        require(self.declaration_fence is None,"NOT_READY","Instance route not enabled")
        iid=text_id(iid)
        body=(tag_instance if PLUGIN=="D" else grammar_instance)(body)
        expected=None if expected is None else count(expected)
        def run(db):
            old=db.execute("SELECT gen FROM instance WHERE scope=? AND id=?",(scope,iid)).fetchone()
            if expected is None:
                require(not old and not db.execute("SELECT 1 FROM tombstone WHERE scope=? AND iid=?",(scope,iid)).fetchone(),"INSTANCE_CONFLICT","ID already used")
                gen=1
            else:
                require(old and old[0]==expected,"GENERATION_CONFLICT","Instance changed")
                gen=expected+1
                require(gen<2**53,"RESOURCE_LIMIT","Generation exhausted")
            refs=self.refs(body)
            previous=set(db.execute("SELECT did,rev FROM refs WHERE scope=? AND iid=?",(scope,iid)))
            for did,rev in refs:
                require(rev<2**53,"INVALID_REQUEST","Revision outside fixture range")
                row=db.execute("SELECT state FROM declaration WHERE scope=? AND id=? AND rev=?",(scope,did,rev)).fetchone()
                require(row and (row[0]=="ACTIVE" or (row[0]=="RETIRED" and (did,rev) in previous)),"DECLARATION_INACTIVE","Missing or inactive declaration")
            if old:
                db.execute("UPDATE instance SET gen=?,body=? WHERE scope=? AND id=?",(gen,canon(body),scope,iid))
                db.execute("DELETE FROM refs WHERE scope=? AND iid=?",(scope,iid))
                db.execute("DELETE FROM coord WHERE scope=? AND iid=?",(scope,iid))
            else:db.execute("INSERT INTO instance VALUES(?,?,?,?)",(scope,iid,gen,canon(body)))
            db.executemany("INSERT INTO refs VALUES(?,?,?,?)",[(scope,iid,did,rev) for did,rev in refs])
            coords=[("DATA",x["id"],x["element"]) for x in body["data"]]
            if PLUGIN=="E":coords.append(("KEY","",body["key"]))
            db.executemany("INSERT INTO coord VALUES(?,?,?,?,?,?,?,?)",[(scope,iid,role,did,*resource(e),canon(e)) for role,did,e in coords])
            return {"id":iid,"generation":gen}
        return self.mutate(scope,op,"put",[iid,expected,body],run)
    def delete(self,scope,op,iid,expected):
        require(self.declaration_fence is None,"NOT_READY","Instance route not enabled")
        iid=text_id(iid);expected=count(expected)
        def run(db):
            row=db.execute("SELECT gen FROM instance WHERE scope=? AND id=?",(scope,iid)).fetchone()
            require(row and row[0]==expected,"GENERATION_CONFLICT","Instance changed")
            db.execute("INSERT INTO tombstone VALUES(?,?,?)",(scope,iid,expected))
            db.execute("DELETE FROM instance WHERE scope=? AND id=?",(scope,iid))
            return {"id":iid,"deleted":True,"generation":expected}
        return self.mutate(scope,op,"delete",[iid,expected],run)
    def _visible(self,db,scope,iid):
        return not db.execute("SELECT 1 FROM refs r JOIN declaration d ON d.scope=r.scope AND d.id=r.did AND d.rev=r.rev WHERE r.scope=? AND r.iid=? AND d.state='REVOKED' LIMIT 1",(scope,iid)).fetchone()
    def get(self,scope,iid):
        require(self.declaration_fence is None,"NOT_READY","Instance route not enabled")
        scope,iid=text_id(scope),text_id(iid)
        with self.db() as db:
            db.execute("BEGIN")
            row=db.execute("SELECT gen,body FROM instance WHERE scope=? AND id=?",(scope,iid)).fetchone()
            return dict(id=iid,generation=row[0],body=json.loads(row[1])) if row and self._visible(db,scope,iid) else None
    def query(self,scope,key,mode="EXACT",after="",limit=100):
        require(self.declaration_fence is None,"NOT_READY","Instance route not enabled")
        scope=text_id(scope);limit=self.limit(limit)
        require(type(after) is str,"INVALID_REQUEST","Invalid cursor")
        if PLUGIN=="D":
            key=declaration_ref(key)
            rev=count(key["revision"]);require(rev<2**53,"INVALID_REQUEST","Revision outside fixture range")
            sql="SELECT iid FROM refs WHERE scope=? AND did=? AND rev=? AND iid>? ORDER BY iid LIMIT ?"
            params=(scope,key["id"],rev,after,limit+1)
        else:
            key=element(key);match(key,key,mode)
            if mode=="EXACT":
                sql="SELECT iid FROM coord WHERE scope=? AND role='KEY' AND element=? AND iid>? ORDER BY iid LIMIT ?"
                params=(scope,canon(key),after,limit+1)
            else:
                sql="SELECT iid FROM coord WHERE scope=? AND role='KEY' AND storage=? AND file=? AND version=? AND iid>? ORDER BY iid LIMIT ?"
                params=(scope,*resource(key),after,limit+1)
        with self.db() as db:
            db.execute("BEGIN")
            ids=[r[0] for r in db.execute(sql,params)]
            out=[]
            for iid in ids[:limit]:
                if not self._visible(db,scope,iid):continue
                gen,raw=db.execute("SELECT gen,body FROM instance WHERE scope=? AND id=?",(scope,iid)).fetchone()
                body=json.loads(raw)
                if PLUGIN=="E" and not match(body["key"],key,mode):continue
                out.append(dict(id=iid,generation=gen,body=body))
            return {"items":out,"next":ids[limit-1] if len(ids)>limit else None,"staged":True}
    def reverse(self,scope,storage,file,version,after="",limit=100):
        require(self.declaration_fence is None,"NOT_READY","Instance route not enabled")
        scope=text_id(scope);limit=self.limit(limit)
        from linker.abc_wire import revision
        storage,file,version=text_id(storage),text_id(file),revision(version)
        with self.db() as db:
            db.execute("BEGIN")
            ids=[r[0] for r in db.execute("SELECT DISTINCT iid FROM coord WHERE scope=? AND storage=? AND file=? AND version=? AND iid>? ORDER BY iid LIMIT ?",(scope,storage,file,version,after,limit+1))]
            out=[]
            for iid in ids[:limit]:
                if not self._visible(db,scope,iid):continue
                for role,did,raw in db.execute("SELECT role,dataid,element FROM coord WHERE scope=? AND iid=? AND storage=? AND file=? AND version=? ORDER BY role,dataid",(scope,iid,storage,file,version)):
                    out.append(dict(id=iid,role=role,dataid=did,element=json.loads(raw)))
            return {"items":out,"next":ids[limit-1] if len(ids)>limit else None,"staged":True}
