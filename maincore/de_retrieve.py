"""Single signed D/E query-to-text transaction bridge, current managed ranges only.
Lock order: FG -> MainCore during final validation; no partial publication.
"""
import base64,datetime,hashlib,time
from common import require,Fault
from linker.error_contract import at_fault
from security_wire import canonical,mask
from linker.abc_wire import exact
from linker.de_index_wire import validate
from .abc_admission import authenticate
from .security import schema
from .managed_owner import load,location,grant
from .abc_beta import AuthorityStore
from . import de_browser,de_index,b_policy,b_segment_policy,session_activity_task as activity,trlog_store
from plugins.C.managed_retrieve import range_plan
from plugins.F.managed_tree import Tree
from plugins.G.managed_cached_port import CachedPort as Port
from plugins.G.managed_retrieve import read_spans
from plugins.B.tasks.B_T006 import evaluate
MAX_BYTES=512*1024
MAX_RANGES=16
def dispatch(c,r,root,authority_db):
    exact(r["payload"],("request",));parent=r["payload"]["request"]
    require(type(parent) is dict and parent.get("target") in ("D","E") and parent.get("operation")=="index.retrieve" and parent.get("trace_id")==r["trace_id"],"ACCESS_DENIED","Exact signed retrieval parent required")
    plugin=parent["target"];p=validate(plugin,"retrieve",parent["payload"]);schema(c);started=time.perf_counter()
    preview=p.get("view")=="preview"
    def select(db,actor,pol):
        if preview:return de_browser.read(db,(plugin,actor),pol["policy_version"],p)
        return de_index.execute(db,(plugin,actor),"query",p)
    def authorize(db,pol):
        require(pol.get("index_management_enabled") is True and pol.get("abc_managed_enabled") is True,"FEATURE_DISABLED","Index and managed storage must be enabled")
        sid,rid,trace,row,env=authenticate(db,parent,pol);cap=mask(row[2])&mask(pol["max_rwxd"])
        require(cap&8,"ACCESS_DENIED","Retrieval requires R")
        for target,op in ((plugin,"index.retrieve"),(plugin,"index.query"),("C","managed.calibrate"),("MainCore","abc.execute")):
            b_policy.effective(pol,target,op,cap,8,parent)
        if preview:
            for op in ("index.declarations","index.get"):
                b_policy.effective(pol,plugin,op,cap,8,parent)
        return sid,rid,trace,row,cap
    with c:
        c.execute("BEGIN IMMEDIATE");pol=load(c)
        sid,rid,trace,row,cap=authorize(c,pol);actor=row[0]
        require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","Retrieval request already accepted")
        require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<4096,"RESOURCE_LIMIT","Session request quota")
        activity.consume(c,sid);de_index.tables(c)
        page=select(c,actor,pol)
        require(sum(len(x["body"]["data"]) for x in page["items"])<=MAX_RANGES,"RESOURCE_LIMIT","Retrieval range limit")
        c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,parent["operation"],row[3]))
        deadline=min(row[3],time.time()+30)
    path=location(root,pol)
    require((path/"managed-unified-fixture.sqlite3").is_file() and (path/"authority.key").is_file(),"NOT_INITIALIZED","Managed storage unavailable")
    key=(path/"authority.key").read_bytes();require(len(key)==32,"INVALID_CONFIG","Managed key invalid")
    store=AuthorityStore(path,key);out=[];total=0
    # Read immutable nodes under an independent WAL snapshot. Reserve the
    # writer only for publication and reject any intervening FG commit.
    with store.db() as db:
        version=db.execute("PRAGMA data_version").fetchone()
        db.execute("BEGIN")
        tree=Tree(Port(db,readonly=True))
        heads={}
        metrics={k:0 for k in ("C","F","B","G")}
        for entry in page["items"]:
            values=[]
            for item in entry["body"]["data"]:
                e=item["element"]
                require(e["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Index retrieval requires explicit byte ranges")
                s,f=e["start"]["S"],e["start"]["F"]
                local=grant(pol,s,f,actor,cap)
                require(mask(local[0])&8,"ACCESS_DENIED","Managed resource R required")
                if (s,f) not in heads:heads[s,f]=store._get(db,s,f)
                m=heads[s,f];require(m is not None,"MAPPING_UNAVAILABLE","Managed resource missing")
                tick=time.perf_counter_ns()
                try:a,b=range_plan(e,m)
                except Fault as exc:raise at_fault(exc,parent,"C","managed.range.plan","managed_retrieve","VU","coordinate_range") from exc
                metrics["C"]+=time.perf_counter_ns()-tick
                total+=b-a
                require(total<=MAX_BYTES,"RESOURCE_LIMIT","Retrieval text exceeds 512 KiB")
                tick=time.perf_counter_ns()
                rows=tree.spans(m["root"],a,b)
                metrics["F"]+=time.perf_counter_ns()-tick
                store.segment_guard=b_segment_policy.Guard(pol,parent,s,f)
                tick=time.perf_counter_ns()
                try:store._check(db,s,f,rows,"1000",local[0],actor,evaluate)
                except Fault as exc:raise at_fault(exc,parent,"B","segment.evaluate","B_T007","VU","footprint") from exc
                metrics["B"]+=time.perf_counter_ns()-tick
                tick=time.perf_counter_ns()
                try:raw=read_spans(db,rows,b-a)
                except Fault as exc:raise at_fault(exc,parent,"G","managed.range.read","managed_retrieve","AE","blob") from exc
                metrics["G"]+=time.perf_counter_ns()-tick
                values.append(dict(id=item["id"],element=e,V=m["V"],I=m["I"],P=m["P"],encoding="base64",data=base64.b64encode(raw).decode("ascii"),sha256=hashlib.sha256(raw).hexdigest()))
            out.append(dict(id=entry["id"],generation=entry["generation"],data=values,target_identity="VERIFIED",target_authorization="READ_VERIFIED",mutation_authorized=False))
        result=dict(items=out,next_after=page["next_after"],bytes=total,mode="current-managed-range",mutation_authorized=False)
        require(len(canonical(result))<=900000,"RESOURCE_LIMIT","Retrieval response exceeds frame budget")
        db.rollback()
        db.execute("BEGIN IMMEDIATE")
        require(db.execute("PRAGMA data_version").fetchone()==version,
                "VERSION_CONFLICT","FG changed during retrieval; retrieve again")
        cc=authority_db()
        try:
            with cc:
                cc.execute("BEGIN IMMEDIATE");live=load(cc)
                require(live["policy_version"]==pol["policy_version"],"POLICY_CHANGED","Authority policy changed during retrieval")
                authorize(cc,live)
                require(time.time()<deadline,"PERMIT_EXPIRED","Retrieval lease expired")
                require(cc.execute("SELECT trace,operation FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone()==(trace,parent["operation"]),"ACCESS_DENIED","Retrieval receipt missing")
                require(canonical(select(cc,actor,live))==canonical(page),"GENERATION_CONFLICT","Index page changed during retrieval")
                if not preview:de_browser.record(cc,(plugin,actor),page,sid,rid)
                if out:
                    stages={"C":"managed.range.plan","F":"tree.spans","B":"segment.evaluate","G":"managed.range.read"}
                    trlog_store.append(cc,[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        type="PERFORMANCE",plugin=k,ec_id=operation,status="success",request_id=rid,
                        agent_id=actor,trace_id=trace,duration_ms=round(metrics[k]/1e6,4))
                        for k,operation in stages.items()])
                trlog_store.append(cc,[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="EC",plugin=plugin,task_id=plugin+"_T003",ec_id="index.retrieve",agent_id=actor,verified_ranges=sum(len(x["data"]) for x in out),phase="COMPLETE",status="success",code="OK",account=pol["principal"],ip=None,request_id=rid,trace_id=trace,bytes=total,duration_ms=round((time.perf_counter()-started)*1000,3))])
        finally:cc.close()
    return result
