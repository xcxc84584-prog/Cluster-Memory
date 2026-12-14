"""GDFCS_T005: durable managed query intents; never stores delivered source bytes.
All transitions use MainCore's writer transaction. No task grants authority.
"""
import json,time,secrets,zlib
from common import require
from security_wire import canonical
from linker.managed_wire import digest
from linker.dfcs_schedule import due_at,pools
from linker.de_dfcs_wire import validate
LIMIT=65536
MAX_ENTRIES=256
MAX_BYTES=1<<20
LEASE=60

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_dfcs(
      seq INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT NOT NULL,id TEXT NOT NULL,
      mode TEXT NOT NULL,rwxd TEXT NOT NULL,fingerprint TEXT NOT NULL,
      due REAL NOT NULL,expires REAL NOT NULL,state TEXT NOT NULL,
      intent BLOB,raw_size INTEGER NOT NULL,lease TEXT,lease_until REAL,
      receipt TEXT,attempts INTEGER NOT NULL DEFAULT 0,UNIQUE(owner,id))""")
    c.execute("CREATE INDEX IF NOT EXISTS de_dfcs_due ON de_dfcs(owner,mode,state,due,seq)")

def CP(action,b):return validate(action,b)
def VU(action,b):CP(action,b)
def TrLog():return dict(task="GDFCS_T005",status="SUCCESS",vu="CHECKED")

def sweep(c,now,history_ttl=3600):
    c.execute("UPDATE de_dfcs SET state='EXPIRED',intent=NULL,lease=NULL,lease_until=NULL WHERE expires<=? AND state NOT IN ('ACKED','EXPIRED')",(now,))
    c.execute("UPDATE de_dfcs SET state='PENDING',lease=NULL,lease_until=NULL,receipt=NULL WHERE lease_until<=? AND state IN ('RUNNING','DELIVERED') AND expires>?",(now,now))
    c.execute("DELETE FROM de_dfcs WHERE state IN ('ACKED','EXPIRED') AND expires+?<=?",(history_ttl,now))

def status(c,owner,i):
    row=c.execute("SELECT mode,rwxd,state,due,expires,attempts,receipt FROM de_dfcs WHERE owner=? AND id=?",(owner,i)).fetchone()
    require(row is not None,"DELIVERY_NOT_FOUND","DFCS intent unavailable")
    mode,rwxd,state,due,expiry,attempts,receipt=row
    return dict(id=i,mode=mode,rwxd=rwxd,state=state,due=due,expires=expiry,attempts=attempts,receipt=receipt)

def AE(c,owner,action,b,session_expiry,*,policy,now):
    sweep(c,now,policy.get("dfcs_history_ttl",3600))
    if action=="instance.dfcs.stats":
        out=pools()
        for rwxd,state,n,size in c.execute("SELECT rwxd,state,count(*),coalesce(sum(length(intent)),0) FROM de_dfcs WHERE owner=? GROUP BY rwxd,state",(owner,)):
            x=out[int(rwxd,2)];x["entries"]+=n;x["states"][state]=n;x["bytes"]=x.get("bytes",0)+size
        for x in out:x.setdefault("bytes",0)
        return dict(pools=out,scope="current_session",active_bytes=sum(x["bytes"] for x in out))
    i=b["id"]
    if action=="instance.dfcs.submit":
        fp=digest(b);old=c.execute("SELECT fingerprint FROM de_dfcs WHERE owner=? AND id=?",(owner,i)).fetchone()
        if old:
            require(old[0]==fp,"DELIVERY_CONFLICT","DFCS ID reused with different intent")
            return dict(status(c,owner,i),duplicate=True)
        mode=b["mode"];delay=b.get("delay",0)
        require(delay<=policy.get("dfcs_max_delay",3600),"RESOURCE_LIMIT","DFCS delay exceeds policy")
        due=due_at(mode,delay,policy.get("dfcs_ud_interval",2),now)
        require(due<session_expiry,"SESSION_EXPIRED","DFCS due exceeds session lifetime")
        raw=canonical(b["request"])
        require(len(raw)<=LIMIT,"RESOURCE_LIMIT","DFCS intent size")
        packed=zlib.compress(raw,3) if mode=="UD" else raw
        count,used=c.execute("SELECT count(*),coalesce(sum(length(intent)),0) FROM de_dfcs").fetchone()
        require(count<min(MAX_ENTRIES,policy.get("dfcs_max_entries",MAX_ENTRIES)) and used+len(packed)<=min(MAX_BYTES,policy.get("dfcs_capacity",MAX_BYTES)),"RESOURCE_LIMIT","DFCS queue full")
        c.execute("INSERT INTO de_dfcs(owner,id,mode,rwxd,fingerprint,due,expires,state,intent,raw_size) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (owner,i,mode,"1000",fp,due,session_expiry,"PENDING",packed,len(raw)))
        return dict(status(c,owner,i),duplicate=False)
    if action=="instance.dfcs.run":
        row=c.execute("SELECT seq,mode,state,due,expires,intent,raw_size FROM de_dfcs WHERE owner=? AND id=?",(owner,i)).fetchone()
        require(row is not None,"DELIVERY_NOT_FOUND","DFCS intent unavailable")
        seq,mode,state,due,expiry,data,n=row
        require(state=="PENDING" and due<=now<expiry,"DELIVERY_NOT_READY","DFCS intent not ready")
        if mode=="GT":
            first=c.execute("SELECT seq FROM de_dfcs WHERE owner=? AND mode='GT' AND state IN ('PENDING','RUNNING','DELIVERED') AND due<=? ORDER BY due,seq LIMIT 1",(owner,now)).fetchone()
            require(first==(seq,),"DELIVERY_NOT_READY","Earlier GT intent unresolved")
        require(type(data) is bytes and 0<n<=LIMIT,"INTEGRITY_ERROR","DFCS stored intent size")
        if mode=="UD":
            z=zlib.decompressobj();raw=z.decompress(data,n+1)
            require(z.eof and not z.unused_data and not z.unconsumed_tail,"INTEGRITY_ERROR","DFCS compressed intent")
        else:raw=data
        require(len(raw)==n,"INTEGRITY_ERROR","DFCS intent length")
        intent=json.loads(raw)
        require(canonical(intent)==raw,"INTEGRITY_ERROR","DFCS intent encoding")
        lease=secrets.token_hex(16)
        c.execute("UPDATE de_dfcs SET state='RUNNING',lease=?,lease_until=?,attempts=attempts+1 WHERE seq=?",(lease,min(expiry,now+LEASE),seq))
        return dict(intent=intent,lease=lease)
    row=status(c,owner,i)
    if action=="instance.dfcs.ack":
        require(row["state"] in ("DELIVERED","ACKED") and row["receipt"]==b["receipt"],"DELIVERY_CONFLICT","DFCS receipt unavailable")
        c.execute("UPDATE de_dfcs SET state='ACKED',intent=NULL,lease=NULL,lease_until=NULL WHERE owner=? AND id=?",(owner,i))
        return dict(id=i,state="ACKED",duplicate=row["state"]=="ACKED")
    require(row["state"]=="DELIVERED" and row["receipt"]==b["receipt"],"DELIVERY_CONFLICT","DFCS receipt unavailable")
    c.execute("UPDATE de_dfcs SET state='PENDING',lease=NULL,lease_until=NULL,receipt=NULL WHERE owner=? AND id=?",(owner,i))
    return dict(id=i,state="PENDING")

def execute(c,owner,action,b,session_expiry,*,policy,clock=time.time):
    VU(action,b);return AE(c,owner,action,b,session_expiry,policy=policy,now=clock())

def check(c,owner,i,lease,*,clock=time.time):
    now=clock()
    row=c.execute("SELECT state,lease,lease_until,expires FROM de_dfcs WHERE owner=? AND id=?",(owner,i)).fetchone()
    require(row is not None and row[0:2]==("RUNNING",lease) and now<min(row[2],row[3]),"DELIVERY_CONFLICT","DFCS lease changed")

def complete(c,owner,i,lease,result,*,clock=time.time):
    check(c,owner,i,lease,clock=clock);now=clock()
    receipt=digest(["dfcs-delivery/1",owner,i,lease,result])
    c.execute("UPDATE de_dfcs SET state='DELIVERED',receipt=?,lease_until=min(expires,?) WHERE owner=? AND id=?",(receipt,now+LEASE,owner,i))
    return dict(result,dfcs=dict(contract="dfcs-delivery/1",id=i,state="DELIVERED",receipt=receipt))

def release(c,owner,i,lease):
    # Failed read may retry; a stale worker cannot release a newer claim.
    c.execute("UPDATE de_dfcs SET state='PENDING',lease=NULL,lease_until=NULL WHERE owner=? AND id=? AND state='RUNNING' AND lease=?",(owner,i,lease))
