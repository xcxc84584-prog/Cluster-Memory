"""G read snapshot DFCS adapter. Other plugin routes must supply their own VU."""
import time,hashlib
from common import require,call
from security_wire import canonical,mask
from .runtime import valid_id,vu
from . import dfcs_pool as store

def limits(c):
    p=c.policy
    return p['dfcs_capacity'],p['dfcs_max_entries'],p['dfcs_ud_interval'],p['dfcs_max_delay'],p['dfcs_batch'],p['dfcs_history_ttl']

def start(c):
    if not c.db.in_transaction:c.db.execute('BEGIN IMMEDIATE')
    store.schema(c.db)
    store.reclaim(c.db,time.time(),limits(c)[5])

def VU(c):
    # Read snapshot is R, not the entire caller session mask. Never trust a payload mask.
    permission=vu(c,c.r['payload'],8,True)
    return store.Scope.verified(c.grant,permission,8)

def authority(c,scope):
    a=call('MainCore','auth.status',{'session_id':scope.sid},c.r['trace_id'])
    require(a['tecc']==scope.tecc and a['policy_version']==scope.policy
            and mask(a['rwxd'])&mask(scope.rwxd)==mask(scope.rwxd),'ACCESS_DENIED','Delivery authorization changed')
    return a

def submit(c,result):
    p=c.r['payload'];mode=p.get('delivery','DD')
    require(mode in ('DD','UD','GT'),'INVALID_DELIVERY','Unknown delivery mode')
    scope=VU(c)
    if mode=='DD':
        require(not p.get('delivery_id') and p.get('delay',0)==0,'INVALID_DELIVERY','DD does not accept scheduling options')
        c.log('DFCS','DFCS-DD',mode='DD',status='delivered',bytes=result.get('length',0),rwxd=scope.rwxd)
        return result
    did=valid_id(p.get('delivery_id'));delay=p.get('delay',0)
    cap,entries,interval,maxdelay,batch,history=limits(c)
    require(type(delay)==int and 0<=delay<=maxdelay and (mode=='GT' or delay==0),'INVALID_DELIVERY','Invalid delivery delay')
    start(c);pool=store.Pool(c.db,scope)
    fingerprint=hashlib.sha256(canonical(p)).hexdigest()
    previous=pool.receipt(did,fingerprint)
    if previous is not None:
        VU(c);return previous
    a=authority(c,scope)
    now=time.time();due=(int(now//interval)+1)*interval if mode=='UD' else now+delay
    certificate=a.get('certificate',{})
    expires=a['expires']
    require(due<expires,'SESSION_EXPIRED','Delivery exceeds session lifetime')
    if certificate.get('mode')=='activity':
        require(due<certificate['idle_expires'],'SESSION_DORMANT','Delivery due beyond current idle deadline; use shorter delay')
        require(certificate['remaining_requests']>=2,'SESSION_BUDGET_EXHAUSTED','Deferred delivery needs at least poll and ACK admissions')
    receipt=pool.enqueue(did,mode,fingerprint,p['storage_id'],now,due,expires,result,cap,entries)
    VU(c)
    c.log('DFCS','DFCS-ENQUEUE',mode=mode,status='pending',delivery_id=did,bytes=receipt['raw_bytes'],
          stored_bytes=receipt['stored_bytes'],rwxd=scope.rwxd)
    return receipt

def poll(c,p):
    require(set(p)<={'mode','limit'},'INVALID_REQUEST','Unknown DFCS poll parameter')
    mode=p.get('mode','UD');require(mode in ('UD','GT'),'INVALID_DELIVERY','Poll UD or GT only')
    n=p.get('limit',1);require(type(n)==int and 1<=n<=limits(c)[4],'RESOURCE_LIMIT','Invalid delivery batch size')
    scope=VU(c);start(c);pool=store.Pool(c.db,scope);now=time.time()
    rows=pool.candidates(mode,now,1 if mode=='GT' else n)
    selected=[];budget=0
    for seq,did,expiry,attempts,rawsize,source,created,digest in rows:
        require(expiry>time.time(),'SESSION_EXPIRED','Delivery expired')
        require(type(rawsize) is int and 0<rawsize<=store.MAX_RAW,'DELIVERY_CORRUPT','Invalid queued size')
        if budget+rawsize+512>store.POLL_BUDGET:
            require(selected,'RESOURCE_LIMIT','Single delivery exceeds reply budget; use authorized stream')
            break
        result=pool.payload(seq,mode,rawsize,digest);budget+=rawsize+512
        selected.append((seq,did,attempts,rawsize,source,created,result))
    # Re-check after materialization and before changing the delivery state.
    require(VU(c)==scope,'ACCESS_DENIED','Pool scope changed')
    out=[]
    for seq,did,attempts,rawsize,source,created,result in selected:
        at=time.time();pool.delivered(seq,at)
        c.log('DFCS','DFCS-POLL',mode=mode,status='delivered',delivery_id=did,attempt=attempts+1,
              bytes=rawsize,wait_ms=round((at-created)*1000,3),rwxd=scope.rwxd)
        out.append(dict(delivery_id=did,mode=mode,state='delivered',attempts=attempts+1,source=source,result=result))
    return {'deliveries':out,'count':len(out),'mode':mode,'batch_limited':len(selected)<len(rows)}

def ack(c,p):
    require(set(p)=={'delivery_id'},'INVALID_REQUEST','ACK requires only delivery_id')
    did=valid_id(p.get('delivery_id'));scope=VU(c);start(c);pool=store.Pool(c.db,scope)
    require(VU(c)==scope,'ACCESS_DENIED','Pool scope changed')
    duplicate=pool.ack(did,time.time())
    if not duplicate:c.log('DFCS','DFCS-ACK',status='acked',delivery_id=did,rwxd=scope.rwxd)
    return {'delivery_id':did,'state':'acked','duplicate':duplicate}

def stats(c,p):
    require(not p,'INVALID_REQUEST','DFCS stats takes no parameters')
    scope=VU(c);start(c)
    a=authority(c,scope)
    grant=dict(c.grant,rwxd=format(mask(c.grant['rwxd'])&mask(a['rwxd'])&mask(c.policy['max_rwxd']),'04b'))
    pools=store.stats(c.db,grant)
    require(VU(c)==scope,'ACCESS_DENIED','Pool scope changed')
    return {'scope':'current_session','pools':pools,'capacity_bytes':limits(c)[0],'max_entries':limits(c)[1],
            'ud_interval_seconds':limits(c)[2],'active_bytes':sum(x['bytes'] for x in pools),
            'certificate':a.get('certificate',{'mode':'fixed','absolute_expires':a['expires']})}
