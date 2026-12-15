import datetime,time,sqlite3,json,re
from common import state_dir,require,Fault,call
class Context:
    def __init__(self,r):
        self.r=r; self.grant=call('MainCore','auth.validate',{'request':r},r['trace_id']); self.policy=call('MainCore','policy.get',{},r['trace_id']); self.events=[]
        require(self.grant['policy_version']==self.policy['policy_version'],'POLICY_CHANGED','Policy version changed')
        self.db=sqlite3.connect(state_dir()/'g_registry.db'); self.db.execute('PRAGMA foreign_keys=ON'); self.db.executescript('CREATE TABLE IF NOT EXISTS formats (id TEXT, version TEXT, data TEXT, PRIMARY KEY(id,version)); CREATE TABLE IF NOT EXISTS spaces (id TEXT PRIMARY KEY, data TEXT);')
    def log(self,typ,task,**fields):
        self.events.append(dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type=typ,plugin='G',task_id=task,request_id=self.r['request_id'],trace_id=self.r['trace_id'],ec_id=self.r.get('operation'),account=self.policy['principal'],ip=None,**fields))
    def flush(self):
        if self.events: call('MainCore','log.append',{'events':self.events},self.r['trace_id'])
def cp(p): require(isinstance(p,dict),'INVALID_REQUEST','Task requires a JSON object'); return p
def vu(c,p,need,diagnostic=False):
    allowed=(0b1111 if c.r["operation"]=="native.delete" and c.grant.get("external_rules") is not None else 0b1110) if not diagnostic else (0b1000 if c.policy['diagnostic'] else 0)
    require((allowed&need)==need,'ACCESS_DENIED','Task permission denied')
    require(time.time()<c.grant['expires'],'SESSION_EXPIRED','Request grant expired')
    require((int(c.grant['rwxd'],2)&need)==need,'ACCESS_DENIED','Session permission insufficient')
    proof=call('MainCore','auth.check',{'session_id':c.grant['session_id'],'request_id':c.r['request_id'],'trace_id':c.r['trace_id'],'operation':c.r['operation'],'rwxd':format(need,'04b')},c.r['trace_id'])
    require(proof['tecc']==c.grant['tecc'] and proof['policy_version']==c.grant['policy_version'],'ACCESS_DENIED','Environment or policy changed'); return proof['rwxd']
def run(c,task,p,AE,CP,VU,TrLog,need,diagnostic=False):
    t=time.perf_counter(); permission='0000'; phase='CP'
    try:
        p=CP(p); phase='VU'; permission=VU(c,p,need,diagnostic); TrLog(c,'VU_NORMAL',task,rwxd=permission,tecc=c.grant['tecc'],level='L1-L2'); phase='AE'; out=AE(c,p); TrLog(c,'PERFORMANCE',task,status='success',duration_ms=round((time.perf_counter()-t)*1000,3),rwxd=permission); return out
    except Exception as e:
        if phase=='VU': TrLog(c,'VU_WARNING',task,rwxd=permission,code=getattr(e,'code','INTERNAL_ERROR'))
        TrLog(c,'ERROR',task,phase=phase,code=getattr(e,'code','INTERNAL_ERROR'),duration_ms=round((time.perf_counter()-t)*1000,3)); raise
def trlog(c,typ,task,**fields): c.log(typ,task,**fields)
def valid_id(x): require(isinstance(x,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',x),'INVALID_ID','Invalid identifier'); return x
def load_space(c,id):
    row=c.db.execute('SELECT data FROM spaces WHERE id=?',(id,)).fetchone(); require(row,'SPACE_NOT_FOUND','Storage is not mounted'); return json.loads(row[0])
def load_format(c,ref):
    require(isinstance(ref,str) and '@' in ref,'INVALID_FORMAT','Use format-id@version'); k,v=ref.rsplit('@',1); row=c.db.execute('SELECT data FROM formats WHERE id=? AND version=?',(k,v)).fetchone(); require(row,'FORMAT_NOT_FOUND','Format is not registered'); return json.loads(row[0])
