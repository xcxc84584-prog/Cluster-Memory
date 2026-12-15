"""Authority-owned durable D/E index. Agent-scoped, candidate-only results.
MainCore holds one transaction across authentication, mutation, receipt and audit.
"""
import datetime,json,hashlib
from common import require,Fault
from security_wire import canonical,mask
from linker.abc_wire import exact
from linker.de_wire import match
from linker.de_index_wire import validate,refs,OPS
from .abc_admission import authenticate
from .security import schema
from .managed_owner import load
from . import b_policy,session_activity_task as activity,trlog_store
from . import de_browser
def tables(c):
    de_browser.schema(c)
    for sql in (
      "CREATE TABLE IF NOT EXISTS de_decl(plugin TEXT,actor TEXT,id TEXT,rev INTEGER,name TEXT,description TEXT,state TEXT,PRIMARY KEY(plugin,actor,id,rev))",
      "CREATE TABLE IF NOT EXISTS de_head(plugin TEXT,actor TEXT,id TEXT,rev INTEGER,name TEXT,PRIMARY KEY(plugin,actor,id),UNIQUE(plugin,actor,name))",
      "CREATE TABLE IF NOT EXISTS de_instance(plugin TEXT,actor TEXT,id TEXT,gen INTEGER,body TEXT,deleted INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(plugin,actor,id))",
      "CREATE TABLE IF NOT EXISTS de_ref(plugin TEXT,actor TEXT,iid TEXT,did TEXT,rev INTEGER,PRIMARY KEY(plugin,actor,iid,did,rev))",
      "CREATE INDEX IF NOT EXISTS de_ref_lookup ON de_ref(plugin,actor,did,rev,iid)",
      "CREATE TABLE IF NOT EXISTS de_index_receipt(plugin TEXT,actor TEXT,oid TEXT,digest TEXT,PRIMARY KEY(plugin,actor,oid))"):
        c.execute(sql)
def active(c,k,did,rev):
    r=c.execute("SELECT state FROM de_decl WHERE plugin=? AND actor=? AND id=? AND rev=?",(*k,did,rev)).fetchone()
    return r is not None and r[0]=="ACTIVE"
def all_active(c,k,plugin,b):return all(active(c,k,d,v) for d,v in refs(plugin,b))
def candidate(c,k,iid,gen,b,deleted=0):
    body=json.loads(b)
    return dict(id=iid,generation=gen,body=body,deleted=bool(deleted),declarations_active=all_active(c,k,k[0],body),
                target_identity="NOT_VERIFIED",target_authorization="NOT_EVALUATED",actionable=False)
def execute(c,k,op,p):
    plugin=k[0];i=p.get("id")
    if op=="declare":
        require(c.execute("SELECT count(*) FROM de_head WHERE plugin=? AND actor=?",k).fetchone()[0]<256,"RESOURCE_LIMIT","Declaration limit")
        require(not c.execute("SELECT 1 FROM de_head WHERE plugin=? AND actor=? AND (id=? OR name=?)",(*k,i,p["name"])).fetchone(),"DECLARATION_CONFLICT","Declaration ID or name already used")
        c.execute("INSERT INTO de_head VALUES(?,?,?,1,?)",(*k,i,p["name"]))
        c.execute("INSERT INTO de_decl VALUES(?,?,?,1,?,?,'ACTIVE')",(*k,i,p["name"],p["description"]))
        return dict(id=i,revision=1,state="ACTIVE")
    if op in ("revise","retire"):
        v=p["expected_revision"]
        r=c.execute("SELECT rev,name FROM de_head WHERE plugin=? AND actor=? AND id=?",(*k,i)).fetchone()
        require(r and r[0]==v,"REVISION_CONFLICT","Declaration revision changed")
        require(active(c,k,i,v),"DECLARATION_INACTIVE","Declaration not active")
        c.execute("UPDATE de_decl SET state=? WHERE plugin=? AND actor=? AND id=? AND rev=?",("RETIRED" if op=="revise" else "REVOKED",*k,i,v))
        if op=="retire":return dict(id=i,revision=v,state="REVOKED")
        require(v<2**53-1 and c.execute("SELECT count(*) FROM de_decl WHERE plugin=? AND actor=?",k).fetchone()[0]<4096,"RESOURCE_LIMIT","Declaration history limit")
        c.execute("INSERT INTO de_decl VALUES(?,?,?,?,?,?,'ACTIVE')",(*k,i,v+1,r[1],p["description"]))
        c.execute("UPDATE de_head SET rev=? WHERE plugin=? AND actor=? AND id=?",(v+1,*k,i))
        return dict(id=i,revision=v+1,state="ACTIVE")
    if op=="declarations":
        rows=c.execute("SELECT d.id,d.rev,d.name,d.description,d.state FROM de_head h JOIN de_decl d ON d.plugin=h.plugin AND d.actor=h.actor AND d.id=h.id AND d.rev=h.rev WHERE h.plugin=? AND h.actor=? AND h.id>? ORDER BY h.id LIMIT ?",(*k,p["after"],p["limit"]+1)).fetchall()
        return dict(items=[dict(zip(("id","revision","name","description","state"),x)) for x in rows[:p["limit"]]],next_after=rows[p["limit"]-1][0] if len(rows)>p["limit"] else None)
    if op in ("put","update","delete","get"):
        old=c.execute("SELECT gen,body,deleted FROM de_instance WHERE plugin=? AND actor=? AND id=?",(*k,i)).fetchone()
        if op=="get":
            require(old and not old[2],"INSTANCE_NOT_FOUND","Active index instance missing")
            return candidate(c,k,i,*old)
        if op=="put":
            require(not old,"INSTANCE_CONFLICT","Instance ID already used")
            require(c.execute("SELECT count(*) FROM de_instance WHERE plugin=? AND actor=?",k).fetchone()[0]<2048,"RESOURCE_LIMIT","Instance and tombstone limit");gen=1
        else:
            require(old and not old[2] and old[0]==p["expected_generation"],"GENERATION_CONFLICT","Instance generation changed")
            require(old[0]<2**53-1,"RESOURCE_LIMIT","Instance generation exhausted");gen=old[0]+1
        if op=="delete":
            c.execute("UPDATE de_instance SET gen=?,deleted=1,body='{}' WHERE plugin=? AND actor=? AND id=?",(gen,*k,i))
            c.execute("DELETE FROM de_ref WHERE plugin=? AND actor=? AND iid=?",(*k,i))
            return dict(id=i,generation=gen,deleted=True)
        b=p["body"];require(all_active(c,k,plugin,b),"DECLARATION_INACTIVE","Instance references inactive declaration")
        c.execute("INSERT INTO de_instance VALUES(?,?,?,?,?,0) ON CONFLICT(plugin,actor,id) DO UPDATE SET gen=excluded.gen,body=excluded.body",( *k,i,gen,canonical(b).decode("ascii")))
        c.execute("DELETE FROM de_ref WHERE plugin=? AND actor=? AND iid=?",(*k,i))
        c.executemany("INSERT INTO de_ref VALUES(?,?,?,?,?)",[( *k,i,d,v) for d,v in refs(plugin,b)])
        return dict(id=i,generation=gen,actionable=False,target_identity="NOT_VERIFIED")
    # Tag uses the declaration index. Grammar scans bounded candidates with complete coordinate identity.
    if plugin=="D":
        d=p["declaration"];v=int(d["revision"])
        require(active(c,k,d["id"],v),"DECLARATION_INACTIVE","Requested Tag declaration is inactive")
        rows=c.execute("SELECT i.id,i.gen,i.body FROM de_ref r JOIN de_instance i ON i.plugin=r.plugin AND i.actor=r.actor AND i.id=r.iid WHERE r.plugin=? AND r.actor=? AND r.did=? AND r.rev=? AND i.deleted=0 AND i.id>? ORDER BY i.id LIMIT ?",(*k,d["id"],v,p["after"],p["limit"]+1)).fetchall()
        result=[candidate(c,k,*x) for x in rows[:p["limit"]]]
        cursor=rows[p["limit"]-1][0] if len(rows)>p["limit"] else None
    else:
        rows=c.execute("SELECT id,gen,body FROM de_instance WHERE plugin=? AND actor=? AND deleted=0 AND id>? ORDER BY id LIMIT 129",(*k,p["after"])).fetchall()
        result=[];cursor=None
        for j,x in enumerate(rows[:128]):
            b=json.loads(x[2])
            if all_active(c,k,plugin,b) and match(b["key"],p["key"],p["mode"]):result.append(candidate(c,k,*x))
            if len(result)>=p["limit"] or j==127:
                cursor=x[0] if j+1<len(rows) else None;break
    return dict(items=result,next_after=cursor,actionable=False,target_identity="NOT_VERIFIED")
def dispatch(c,r):
    exact(r["payload"],("request",));parent=r["payload"]["request"]
    require(type(parent) is dict and parent.get("target") in ("D","E") and parent.get("trace_id")==r["trace_id"] and type(parent.get("operation")) is str and parent["operation"].startswith("index."),"ACCESS_DENIED","Exact signed index parent required")
    plugin=parent["target"];op=parent["operation"][6:];p=validate(plugin,op,parent["payload"]);need=OPS[op]
    schema(c);c.execute("BEGIN IMMEDIATE");pol=load(c)
    require(pol.get("index_management_enabled") is True,"FEATURE_DISABLED","Owner must enable private index management at initialization")
    sid,rid,trace,row,env=authenticate(c,parent,pol);cap=mask(row[2])&mask(pol["max_rwxd"])
    require(cap&need==need,"ACCESS_DENIED","Index operation exceeds session permission")
    b_policy.effective(pol,plugin,parent["operation"],cap,need,parent)
    require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","Index request already accepted")
    require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<4096,"RESOURCE_LIMIT","Session request quota")
    activity.consume(c,sid);tables(c);k=(plugin,row[0])
    if "operation_id" in p:
        oid=p["operation_id"];sig=hashlib.sha256(canonical([op,p])).hexdigest()
        old=c.execute("SELECT digest FROM de_index_receipt WHERE plugin=? AND actor=? AND oid=?",(*k,oid)).fetchone()
        require(not old,"OPERATION_CONFLICT","Operation ID already committed; inspect current index state")
        require(c.execute("SELECT count(*) FROM de_index_receipt WHERE plugin=? AND actor=?",k).fetchone()[0]<8192,"RESOURCE_LIMIT","Index receipt quota")
        c.execute("INSERT INTO de_index_receipt VALUES(?,?,?,?)",(*k,oid,sig))
    if "view" in p:
        for required in ("index.query","index.get"):
            b_policy.effective(pol,plugin,required,cap,8,parent)
        result=de_browser.read(c,k,pol["policy_version"],p)
    else:
        result=execute(c,k,op,p)
        de_browser.changed(c,k,op,p)
    require(len(canonical(result))<=750000,"RESOURCE_LIMIT","Index response exceeds bound")
    authenticate(c,parent,pol)
    c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,parent["operation"],row[3]))
    trlog_store.append(c,[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="EC",plugin=plugin,task_id=plugin+"_T003",ec_id=parent["operation"],phase="COMMIT",status="success",code="OK",account=pol["principal"],ip=None,request_id=rid,trace_id=trace)])
    return result
