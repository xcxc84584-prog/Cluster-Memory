"""DFCS: persistent bounded delivery queue for authorized G native read snapshots."""
import json,time,hashlib,zlib,sqlite3
from common import require,Fault,call
from security_wire import canonical
from .runtime import valid_id
from linker.dfcs_schedule import due_at
def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS dfcs_delivery(
      seq INTEGER PRIMARY KEY AUTOINCREMENT, sid TEXT NOT NULL, tecc TEXT NOT NULL,
      policy INTEGER NOT NULL, rwxd TEXT NOT NULL, did TEXT NOT NULL,
      mode TEXT NOT NULL, fingerprint TEXT NOT NULL, source TEXT NOT NULL,
      created REAL NOT NULL, due REAL NOT NULL, expires REAL NOT NULL,
      state TEXT NOT NULL, data BLOB, raw_size INTEGER NOT NULL, stored_size INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0, delivered REAL, acked REAL,
      UNIQUE(sid,did))""")
    db.execute('CREATE INDEX IF NOT EXISTS dfcs_due ON dfcs_delivery(sid,mode,state,due,seq)')
def limits(c):
    p=c.policy
    return p['dfcs_capacity'],p['dfcs_max_entries'],p['dfcs_ud_interval'],p['dfcs_max_delay'],p['dfcs_batch'],p['dfcs_history_ttl']
def start(c):
    schema(c.db)
    # The dispatcher holds the G-private registry transaction. Serialize quota changes.
    if not c.db.in_transaction: c.db.execute('BEGIN IMMEDIATE')
    now=time.time()
    c.db.execute("UPDATE dfcs_delivery SET state='expired',data=NULL WHERE expires<=? AND state IN ('pending','delivered')",(now,))
    c.db.execute("DELETE FROM dfcs_delivery WHERE state IN ('acked','expired') AND expires+?<=?",(limits(c)[5],now))
def scope(c):
    return c.grant['session_id'],c.grant['tecc'],c.grant['policy_version'],'1000'
def receipt(row):
    return dict(delivery_id=row[0],mode=row[1],state=row[2],due=row[3],expires=row[4],attempts=row[5],raw_bytes=row[6],stored_bytes=row[7],rwxd='1000')
def submit(c,result):
    p=c.r['payload']; mode=p.get('delivery','DD')
    require(mode in ('DD','UD','GT'),'INVALID_DELIVERY','Unknown delivery mode')
    if mode=='DD':
        require(not p.get('delivery_id') and p.get('delay',0)==0,'INVALID_DELIVERY','DD does not accept scheduling options')
        c.log('DFCS','DFCS-DD',mode='DD',status='delivered',bytes=result.get('length',0)); return result
    did=valid_id(p.get('delivery_id')); delay=p.get('delay',0)
    cap,entries,interval,maxdelay,batch,history=limits(c)
    require(type(delay)==int and 0<=delay<=maxdelay and (mode=='GT' or delay==0),'INVALID_DELIVERY','Invalid delivery delay')
    start(c); sid,tecc,policy,rwxd=scope(c)
    fingerprint=hashlib.sha256(canonical(p)).hexdigest()
    row=c.db.execute('SELECT did,mode,state,due,expires,attempts,raw_size,stored_size,fingerprint FROM dfcs_delivery WHERE sid=? AND did=?',(sid,did)).fetchone()
    if row:
        require(row[8]==fingerprint,'DELIVERY_CONFLICT','Delivery ID reused with different request')
        return dict(receipt(row),duplicate=True)
    now=time.time(); due=due_at(mode,delay,interval,now)
    auth=call('MainCore','auth.status',{'session_id':sid},c.r['trace_id'])
    require(auth['tecc']==tecc and auth['policy_version']==policy and due<auth['expires'],'SESSION_EXPIRED','Delivery exceeds session lifetime')
    raw=canonical(result); packed=zlib.compress(raw,3) if mode=='UD' else raw
    count,used=c.db.execute("SELECT COUNT(*),COALESCE(SUM(CASE WHEN data IS NOT NULL THEN stored_size ELSE 0 END),0) FROM dfcs_delivery").fetchone()
    require(count<entries and used+len(packed)<=cap,'RESOURCE_LIMIT','DFCS queue full; acknowledge or wait for authorized expiry')
    c.db.execute('INSERT INTO dfcs_delivery(sid,tecc,policy,rwxd,did,mode,fingerprint,source,created,due,expires,state,data,raw_size,stored_size) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(sid,tecc,policy,rwxd,did,mode,fingerprint,p['storage_id'],now,due,auth['expires'],'pending',packed,len(raw),len(packed)))
    c.log('DFCS','DFCS-ENQUEUE',mode=mode,status='pending',delivery_id=did,bytes=len(raw),stored_bytes=len(packed))
    return dict(delivery_id=did,mode=mode,state='pending',due=due,expires=auth['expires'],rwxd=rwxd,raw_bytes=len(raw),stored_bytes=len(packed),attempts=0,duplicate=False)
def poll(c,p):
    mode=p.get('mode','UD'); require(mode in ('UD','GT'),'INVALID_DELIVERY','Poll UD or GT only')
    n=p.get('limit',1); require(type(n)==int and 1<=n<=limits(c)[4],'RESOURCE_LIMIT','Invalid delivery batch size')
    start(c); sid,tecc,policy,rwxd=scope(c); now=time.time()
    rows=c.db.execute("SELECT seq,did,mode,state,due,expires,attempts,raw_size,stored_size,data,source,created FROM dfcs_delivery WHERE sid=? AND tecc=? AND policy=? AND rwxd=? AND mode=? AND state IN ('pending','delivered') AND due<=? ORDER BY due,seq LIMIT ?",(sid,tecc,policy,rwxd,mode,now,1 if mode=='GT' else n)).fetchall()
    out=[]
    for row in rows:
        seq,did,mode,state,due,expiry,attempts,rawsize,stored,data,source,created=row
        require(expiry>time.time(),'SESSION_EXPIRED','Delivery expired')
        raw=zlib.decompress(data) if mode=='UD' else data
        require(len(raw)==rawsize,'INVALID_RESPONSE','Corrupt queued data')
        c.db.execute("UPDATE dfcs_delivery SET state='delivered',attempts=attempts+1,delivered=COALESCE(delivered,?) WHERE seq=?",(now,seq))
        c.log('DFCS','DFCS-POLL',mode=mode,status='delivered',delivery_id=did,attempt=attempts+1,bytes=rawsize,wait_ms=round((now-created)*1000,3))
        out.append(dict(delivery_id=did,mode=mode,state='delivered',attempts=attempts+1,source=source,result=json.loads(raw)))
    return {'deliveries':out,'count':len(out),'mode':mode}
def ack(c,p):
    did=valid_id(p.get('delivery_id')); start(c); sid,tecc,policy,rwxd=scope(c)
    row=c.db.execute('SELECT state,mode FROM dfcs_delivery WHERE sid=? AND tecc=? AND policy=? AND rwxd=? AND did=?',(sid,tecc,policy,rwxd,did)).fetchone()
    require(row,'DELIVERY_NOT_FOUND','Delivery unavailable in this session')
    require(row[0] in ('delivered','acked'),'DELIVERY_NOT_READY','Delivery has not been received')
    if row[0]=='delivered':
        c.db.execute("UPDATE dfcs_delivery SET state='acked',data=NULL,acked=? WHERE sid=? AND did=?",(time.time(),sid,did))
        c.log('DFCS','DFCS-ACK',mode=row[1],status='acked',delivery_id=did)
    return {'delivery_id':did,'state':'acked','duplicate':row[0]=='acked'}
def stats(c,p):
    start(c); sid,tecc,policy,rwxd=scope(c)
    rows=c.db.execute('SELECT rwxd,state,COUNT(*),COALESCE(SUM(CASE WHEN data IS NOT NULL THEN stored_size ELSE 0 END),0),COALESCE(SUM(attempts),0),COALESCE(SUM(raw_size),0),COALESCE(SUM(stored_size),0) FROM dfcs_delivery WHERE sid=? AND tecc=? AND policy=? GROUP BY rwxd,state',(sid,tecc,policy)).fetchall()
    pools=[{'rwxd':format(i,'04b'),'entries':0,'bytes':0,'states':{},'attempts':0,'raw_bytes':0,'stored_bytes':0} for i in range(16)]
    for code,state,count,size,attempts,raw,stored in rows:
        x=pools[int(code,2)]; x['entries']+=count; x['bytes']+=size; x['states'][state]=count; x['attempts']+=attempts; x['raw_bytes']+=raw; x['stored_bytes']+=stored
    return {'scope':'current_session','pools':pools,'capacity_bytes':limits(c)[0],'max_entries':limits(c)[1],'ud_interval_seconds':limits(c)[2],'active_bytes':sum(x['bytes'] for x in pools)}
