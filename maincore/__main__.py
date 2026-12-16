"""Trusted local policy authority and audit store."""
import json,sqlite3,getpass
from pathlib import Path
from .security import handle as auth_handle
from . import trlog_store,b_policy
from common import state_dir,read_req,reply,emit,require,Fault
DEFAULT={'max_read_bytes':65536,'max_list':100,'timeout':10,'max_concurrency':1,'buffer_limit':1048576,'ud_interval_ms':0,'policy_version':1,'max_rwxd':'1110','session_ttl':3600,'challenge_ttl':60,'request_ttl':120,'dfcs_capacity':1048576,'dfcs_max_entries':256,'dfcs_ud_interval':2,'dfcs_max_delay':3600,'dfcs_batch':4,'dfcs_history_ttl':3600,'stream_max_bytes':17179869184,'stream_chunk_bytes':4194304,'stream_slots':2,'stream_pipeline_buffers':3,'stream_check_bytes':134217728,'stream_check_seconds':2,'stream_request_ttl':1800}
def db():
    p=state_dir(); p.mkdir(parents=True,exist_ok=True,mode=0o700)
    c=sqlite3.connect(p/'maincore.db'); c.execute('CREATE TABLE IF NOT EXISTS policy (key TEXT PRIMARY KEY, val TEXT NOT NULL)'); c.execute('CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY, ts TEXT, event TEXT, body TEXT)'); trlog_store.schema(c); return c
def dispatch(r):
    op=r['operation']; p=r['payload']; c=db()
    try:
        with c:
            row=c.execute("SELECT val FROM policy WHERE key='active'").fetchone()
            if op=='init':
                require(not row,'ALREADY_INITIALIZED','Initialization is one-time')
                roots=[str(Path(x).resolve(strict=True)) for x in p.get('roots',[])]; require(all(Path(x).is_dir() for x in roots),'INVALID_ROOT','Roots must be directories')
                hosts=p.get('hosts',[]); require(all(isinstance(h,str) and h and '/' not in h and '@' not in h for h in hosts),'INVALID_HOST','Use hostname or IP only')
                pol=dict(DEFAULT,roots=roots,hosts=[h.lower() for h in hosts],principal=getpass.getuser(),diagnostic=bool(p.get('diagnostic',False)),activity_certificates=p.get('activity_certificates') is True,maintenance_enabled=p.get('maintenance_enabled') is True,external_lists_enabled=p.get('external_lists_enabled') is True,locator_enabled=p.get('locator_enabled') is True,index_management_enabled=p.get('index_management_enabled') is True,**b_policy.init(p.get('owner_policy_public_key')))
                c.execute("INSERT INTO policy VALUES('active',?)",(json.dumps(pol),)); return {'initialized':True,'policy':pol}
            require(row,'NOT_INITIALIZED','Run cm init with authorized roots/hosts')
            pol=dict(DEFAULT,**json.loads(row[0])); require(pol['principal']==getpass.getuser(),'ACCESS_DENIED','Local principal mismatch')
            if op=='owner.retrieval.enable':
                from .local_owner_features import execute
                return execute(c,r,pol)
            if op.startswith('b.managed.'):
                from .managed_owner import dispatch as managed_dispatch
                return managed_dispatch(c,r,state_dir(),db)
            if op in ('b.read-review.list','b.read-review.decide'):
                from .b_external_read_review import owner
                return owner(c,r,pol)
            if op.startswith('b.ui.'):
                return b_policy.owner(c,r,pol)
            if op=='maintenance.index.tick':
                from .de_maintenance import execute as index_tick
                return index_tick(c,r)
            if op=='de.index.execute':
                from .de_index import dispatch as index_dispatch
                if isinstance(p.get('request'),dict) and p['request'].get('operation')=='index.retrieve':
                    from .de_retrieve import dispatch as retrieve
                    return retrieve(c,r,state_dir(),db)
                return index_dispatch(c,r)
            if op=='abc.calibrate':
                from .managed_calibration import dispatch as calibrate
                return calibrate(c,r,state_dir(),db)
            if op=='abc.execute':
                from .abc_beta import execute
                try:
                    result=execute(c,r,pol,state_dir(),db)
                    import datetime
                    cmd=p["command"]
                    manifest=result.get("manifest") or {}
                    try:
                        trlog_store.append(c,[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            type="USER_OPERATION",plugin="MainCore",ec_id="abc.execute",status="success",
                            operation=cmd["operation"],before_revision=cmd.get("expected_current_revision"),
                            after_revision=manifest.get("V"),iteration=manifest.get("I"),
                            request_id=r["request_id"],trace_id=r["trace_id"])])
                        c.commit()
                    except sqlite3.Error as err:
                        raise Fault("OUTCOME_UNKNOWN","ABC completed; check receipt before retry") from err
                    return result
                except Fault as exc:
                    c.rollback()
                    loc=(exc.detail or {}).get("location",{})
                    if exc.code=="SEGMENT_NOT_AUTHORIZED" or loc.get("operation")=="segment.evaluate":
                        try:
                            trlog_store.append(c,[dict(timestamp=__import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
                                type="VU_WARNING",plugin="B",task_id="B_T007",ec_id="abc.execute",phase="VU",
                                status="denied",code=exc.code,account=pol["principal"],ip=None,
                                request_id=r["request_id"],trace_id=r["trace_id"])])
                            c.commit()
                        except (Fault,sqlite3.Error):c.rollback()
                    raise
            if op.startswith('auth.'):
                try:
                    result=auth_handle(c,op,p,pol)
                    c.execute("INSERT INTO logs(ts,event,body) VALUES(datetime('now'),?,?)",('VU_NORMAL',json.dumps({'type':'VU_NORMAL','operation':op,'timestamp':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),'account':pol['principal'],'status':'success','request_id':r['request_id'],'trace_id':r['trace_id'],'plugin':'MainCore'})))
                    return result
                except (Fault,ValueError) as e:
                    c.rollback(); c.execute("INSERT INTO logs(ts,event,body) VALUES(datetime('now'),?,?)",('VU_WARNING',json.dumps({'type':'VU_WARNING','operation':op,'timestamp':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),'account':pol['principal'],'code':getattr(e,'code','INVALID_AUTH'),'request_id':r['request_id'],'trace_id':r['trace_id'],'plugin':'MainCore'}))); c.commit()
                    if isinstance(e,ValueError): raise Fault('INVALID_AUTH','Malformed authentication input')
                    raise
            if op=='policy.get': return {k:v for k,v in pol.items() if k not in ('b_route_rules','b_segment_rules','b_external_rules','b_owner_public_key','b_state_id','managed_store_id','managed_grants')}
            if op=='log.append': return trlog_store.append(c,p.get('events',[]))
            if op=='log.list':
                from .trlog_query_task import AE
                return AE(c,p)
            if op=='log.sync':
                from .trlog_sync_task import AE
                return AE(c,p)
            if op=='log.browse':
                from .trlog_browse_task import AE
                return AE(c,p)
            if op=='log.stats':
                from .trlog_stats_task import AE
                return AE(c,p)
            if op=='log.config.get': return trlog_store.config(c)
            if op=='log.config.set':
                from .trlog_config_task import AE
                return AE(c,r,pol)
            if op=='status': return {'maincore':'ready','policy_version':pol['policy_version'],'principal':pol['principal']}
            raise Fault('UNSUPPORTED_OPERATION','Unknown MainCore operation')
    finally: c.close()
if __name__=='__main__':
    r=read_req(); emit(reply(r,lambda:dispatch(r)))

