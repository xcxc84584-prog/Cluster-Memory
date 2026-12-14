"""DE-04 private fixture maintenance, no live permissions or route."""
import copy,json
from common import require,Fault
from linker.abc_wire import text_id
from linker.de_wire import tag_instance,grammar_instance
from linker.de_projection_fixture import project
from .index_store import IndexStore,PLUGIN,canon,digest,resource

class Validator(IndexStore):
    def __init__(self,path,*,fixture=False):
        super().__init__(path,fixture=fixture)
        with self.db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS maintenance(
                scope TEXT NOT NULL,iid TEXT NOT NULL,ticket INTEGER NOT NULL,
                state TEXT NOT NULL,reason TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(scope,iid),
                FOREIGN KEY(scope,iid) REFERENCES instance(scope,id) ON DELETE CASCADE);
            CREATE INDEX IF NOT EXISTS maintenance_pending ON maintenance(scope,state,iid);
            CREATE TABLE IF NOT EXISTS maintenance_epoch(scope TEXT PRIMARY KEY,epoch INTEGER NOT NULL);
            """)
            if "next_due" not in {r[1] for r in db.execute("PRAGMA table_info(maintenance)")}:
                db.execute("ALTER TABLE maintenance ADD COLUMN next_due REAL NOT NULL DEFAULT 0")
            db.execute("CREATE INDEX IF NOT EXISTS maintenance_due ON maintenance(scope,next_due,attempts,iid)")
    def _visible(self,db,scope,iid):
        return super()._visible(db,scope,iid) and not db.execute("SELECT 1 FROM maintenance WHERE scope=? AND iid=?",(scope,iid)).fetchone()
    def enqueue(self,scope,op,storage,file):
        storage,file=text_id(storage),text_id(file)
        def run(db):
            ids=[x[0] for x in db.execute("SELECT DISTINCT iid FROM coord WHERE scope=? AND storage=? AND file=? LIMIT 4097",(scope,storage,file))]
            require(len(ids)<=4096,"RESOURCE_LIMIT","Fixture event budget; no partial scheduling")
            db.execute("INSERT INTO maintenance_epoch VALUES(?,1) ON CONFLICT(scope) DO UPDATE SET epoch=epoch+1",(scope,))
            epoch=db.execute("SELECT epoch FROM maintenance_epoch WHERE scope=?",(scope,)).fetchone()[0]
            require(epoch<2**53,"RESOURCE_LIMIT","Event epoch exhausted")
            for iid in ids:
                db.execute("""INSERT INTO maintenance(scope,iid,ticket,state,reason) VALUES(?,?,?,'PENDING','SOURCE_CHANGED')
                ON CONFLICT(scope,iid) DO UPDATE SET ticket=excluded.ticket,state='PENDING',reason='SOURCE_CHANGED',attempts=0,next_due=0""",(scope,iid,epoch))
            return {"queued":len(ids)}
        return self.mutate(scope,op,"maintenance_enqueue",[storage,file],run)
    def pending(self,scope,limit=100):
        scope=text_id(scope);limit=self.limit(limit)
        with self.db() as db:
            return [dict(zip(("id","ticket","state","reason","attempts"),r)) for r in db.execute("SELECT iid,ticket,state,reason,attempts FROM maintenance WHERE scope=? ORDER BY attempts,iid LIMIT ?",(scope,limit))]
    def snapshot(self,scope,iid):
        with self.db() as db:
            db.execute("BEGIN")
            row=db.execute("SELECT m.ticket,i.gen,i.body FROM maintenance m JOIN instance i ON i.scope=m.scope AND i.id=m.iid WHERE m.scope=? AND m.iid=?",(scope,iid)).fetchone()
            return (row[0],row[1],json.loads(row[2])) if row else None
    def plan(self,body,provider):
        new=copy.deepcopy(body);out=[];mapping={}
        contexts={}; versions={}
        def resolve(e):
            try:
                k=resource(e)
                if k not in contexts:contexts[k]=provider(k)
                c=contexts[k]
                if c is not None:
                    v=c.get("current")
                    if k[:2] in versions and versions[k[:2]]!=v:return {"state":"UNKNOWN","reason":"SNAPSHOT_MISMATCH"}
                    versions[k[:2]]=v
                return project(e,c)
            except (Fault,KeyError,OSError,TimeoutError):return {"state":"UNKNOWN","reason":"PROVIDER_UNAVAILABLE"}
        if PLUGIN=="E":
            q=resolve(body["key"])
            if q["state"]=="UNKNOWN":return "RETRY",q["reason"],None
            if q["state"]=="DELETED":return "DELETE","KEY_DELETED",None
            if len(q["elements"])!=1 or q["coverage"]!="COMPLETE":return "RETRY","KEY_IDENTITY_CHANGED",None
            new["key"]=q["elements"][0]
        reserved={x["id"] for x in body["data"]}
        for item in body["data"]:
            q=resolve(item["element"]);did=item["id"]
            if q["state"]=="UNKNOWN":return "RETRY",q["reason"],None
            mapping[did]=[]
            for n,e in enumerate(q["elements"]):
                key=did if n==0 else "split-"+digest([did,n,e])
                if n and key in reserved:return "RETRY","DATA_ID_COLLISION",None
                reserved.add(key);mapping[did].append(key);out.append(dict(id=key,element=e))
                if len(out)>4096:return "RETRY","RESOURCE_LIMIT",None
        if not out:return "DELETE","DATA_DELETED",None
        new["data"]=out
        if PLUGIN=="E":
            new["describe"]=[dict(target=k,declaration=b["declaration"]) for b in body["describe"] for k in mapping[b["target"]]]
            if not new["describe"]:return "RETRY","DESCRIBE_REQUIRED",None
            if len(new["describe"])>4096:return "RETRY","RESOURCE_LIMIT",None
        try:new=(tag_instance if PLUGIN=="D" else grammar_instance)(new)
        except Fault as e:return "RETRY",e.code,None
        return "KEEP" if new==body else "REPAIR","VERIFIED",new
    def maintain(self,scope,iid,provider,*,schedule=None):
        scope,iid=text_id(scope),text_id(iid)
        snap=self.snapshot(scope,iid)
        if snap is None:return {"state":"NOT_PENDING"}
        ticket,gen,body=snap
        state,reason,new=self.plan(body,provider)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                current=db.execute("SELECT m.ticket,i.gen FROM maintenance m JOIN instance i ON i.scope=m.scope AND i.id=m.iid WHERE m.scope=? AND m.iid=?",(scope,iid)).fetchone()
                if schedule is not None:
                    scheduled=db.execute('SELECT ticket,attempts,next_due FROM maintenance WHERE scope=? AND iid=?',(scope,iid)).fetchone()
                    if scheduled!=schedule[:3]:
                        db.rollback();return {'state':'CONFLICT'}
                if current!=(ticket,gen):
                    db.rollback();return {"state":"CONFLICT"}
                if not super()._visible(db,scope,iid):
                    state,reason="RETRY","DECLARATION_REVOKED"
                if state=="RETRY":
                    if schedule is None:
                        db.execute("UPDATE maintenance SET state='RETRY',reason=?,attempts=attempts+1 WHERE scope=? AND iid=?",(reason,scope,iid))
                    else:
                        now,base,maximum=schedule[3:]
                        delay=min(maximum,base*(2**min(schedule[1],20)))
                        db.execute("UPDATE maintenance SET state='RETRY',reason=?,attempts=attempts+1,next_due=? WHERE scope=? AND iid=?",(reason,now+delay,scope,iid))
                elif state=="DELETE":
                    db.execute("INSERT INTO tombstone VALUES(?,?,?)",(scope,iid,gen))
                    db.execute("DELETE FROM instance WHERE scope=? AND id=?",(scope,iid))
                else:
                    if state=="REPAIR":
                        require(gen+1<2**53,"RESOURCE_LIMIT","Generation exhausted")
                        # Existing declaration references only; no fresh semantic bindings.
                        refs=self.refs(new)
                        require(set(refs)<=set(self.refs(body)),"INVALID_REQUEST","Unexpected declaration")
                        db.execute("UPDATE instance SET gen=?,body=? WHERE scope=? AND id=?",(gen+1,canon(new),scope,iid))
                        db.execute("DELETE FROM refs WHERE scope=? AND iid=?",(scope,iid))
                        db.execute("DELETE FROM coord WHERE scope=? AND iid=?",(scope,iid))
                        db.executemany("INSERT INTO refs VALUES(?,?,?,?)",[(scope,iid,did,rev) for did,rev in refs])
                        coords=[("DATA",x["id"],x["element"]) for x in new["data"]]
                        if PLUGIN=="E":coords.append(("KEY","",new["key"]))
                        db.executemany("INSERT INTO coord VALUES(?,?,?,?,?,?,?,?)",[(scope,iid,role,did,*resource(e),canon(e)) for role,did,e in coords])
                    db.execute("DELETE FROM maintenance WHERE scope=? AND iid=?",(scope,iid))
                db.commit();return {"state":state,"reason":reason}
            except BaseException:
                db.rollback();raise
    def tick(self,scope,provider,limit=100):
        return [dict(id=j["id"],**self.maintain(scope,j["id"],provider)) for j in self.pending(scope,limit)]

    def scheduled_tick(self,scope,provider,now,limit=100,base=5,maximum=3600):
        """Fixture scheduling contract only; caller must supply evidence provider."""
        import math
        scope=text_id(scope);limit=self.limit(limit)
        require(type(now) in (int,float) and math.isfinite(now) and now>=0
                and type(base) is int and type(maximum) is int and 1<=base<=maximum<=86400,
                "INVALID_REQUEST","Invalid maintenance schedule")
        with self.db() as db:
            due=db.execute("SELECT iid,ticket,attempts,next_due FROM maintenance WHERE scope=? AND next_due<=? ORDER BY next_due,attempts,iid LIMIT ?",(scope,now,limit)).fetchall()
        return [dict(id=iid,**self.maintain(scope,iid,provider,schedule=(ticket,attempts,deadline,now,base,maximum)))
                for iid,ticket,attempts,deadline in due]
