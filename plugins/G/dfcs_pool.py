"""G-private DFCS storage plane. All data access is exact-scope.

Only trusted callers may construct a Scope from an actual VU receipt.
This module is not a public grant issuer or arbitrary-payload CLI.
"""
from dataclasses import dataclass
import hashlib,json,math,sqlite3,zlib
from common import require,Fault
from security_wire import canonical,mask

MAX_RAW=999_488
POLL_BUDGET=1_000_000

@dataclass(frozen=True)
class Scope:
    sid:str
    tecc:str
    policy:int
    rwxd:str
    def __post_init__(self):
        require(type(self.sid) is str and bool(self.sid) and type(self.tecc) is str and bool(self.tecc)
                and type(self.policy) is int and self.policy>0,"INVALID_SCOPE","DFCS scope required")
        require(type(self.rwxd) is str and len(self.rwxd)==4 and set(self.rwxd)<={"0","1"} and self.rwxd!="0000",
                "ACCESS_DENIED","0000 or invalid pool is not accessible")
    @classmethod
    def verified(cls,grant,permission,need):
        require(type(need) is int and 0<need<16 and permission==format(need,"04b")
                and mask(grant["rwxd"])&need==need,"ACCESS_DENIED","Pool needs exact verified task permission")
        return cls(grant["session_id"],grant["tecc"],grant["policy_version"],permission)
    def args(self):return self.sid,self.tecc,self.policy,self.rwxd

WHERE="sid=? AND tecc=? AND policy=? AND rwxd=?"

def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS dfcs_delivery(
      seq INTEGER PRIMARY KEY AUTOINCREMENT, sid TEXT NOT NULL, tecc TEXT NOT NULL,
      policy INTEGER NOT NULL, rwxd TEXT NOT NULL, did TEXT NOT NULL,
      mode TEXT NOT NULL, fingerprint TEXT NOT NULL, source TEXT NOT NULL,
      created REAL NOT NULL, due REAL NOT NULL, expires REAL NOT NULL,
      state TEXT NOT NULL, data BLOB, raw_size INTEGER NOT NULL, stored_size INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0, delivered REAL, acked REAL,
      data_sha256 TEXT, UNIQUE(sid,did))""")
    # Serialize migration within the caller's G transaction. Legacy rows are not rewritten.
    if "data_sha256" not in {r[1] for r in db.execute("PRAGMA table_info(dfcs_delivery)")}:
        db.execute("ALTER TABLE dfcs_delivery ADD COLUMN data_sha256 TEXT")
    db.execute("CREATE INDEX IF NOT EXISTS dfcs_pool_due ON dfcs_delivery(sid,tecc,policy,rwxd,mode,state,due,seq)")
    db.execute("CREATE INDEX IF NOT EXISTS dfcs_expiry ON dfcs_delivery(state,expires,seq)")
    db.execute("CREATE INDEX IF NOT EXISTS dfcs_ready_order ON dfcs_delivery(sid,tecc,policy,rwxd,mode,due,seq) WHERE state IN ('pending','delivered')")

def reclaim(db,now,history):
    db.execute("UPDATE dfcs_delivery SET state='expired',data=NULL WHERE expires<=? AND state IN ('pending','delivered')",(now,))
    db.execute("DELETE FROM dfcs_delivery WHERE state IN ('acked','expired') AND expires+?<=?",(history,now))

def reclaim_batch(db,now,history,batch):
    """Only terminal/expired queue data, never an unexpired pending delivery."""
    require(db.in_transaction and type(batch) is int and 1<=batch<=256,
            "INVALID_TRANSACTION","Bounded serialized reclamation required")
    rows=db.execute("SELECT seq,stored_size FROM dfcs_delivery WHERE state IN ('pending','delivered') AND expires<=? ORDER BY expires,seq LIMIT ?",(now,batch)).fetchall()
    db.executemany("UPDATE dfcs_delivery SET state='expired',data=NULL WHERE seq=? AND expires<=? AND state IN ('pending','delivered')",((r[0],now) for r in rows))
    remaining=batch-len(rows)
    old=db.execute("SELECT seq FROM dfcs_delivery WHERE state IN ('acked','expired') AND expires<=? ORDER BY expires,seq LIMIT ?",(now-history,remaining)).fetchall()
    db.executemany("DELETE FROM dfcs_delivery WHERE seq=? AND state IN ('acked','expired') AND expires<=?",((r[0],now-history) for r in old))
    return {"expired":len(rows),"receipts_removed":len(old),"payload_bytes_reclaimed":sum(r[1] for r in rows),
            "batch_limited":len(rows)+len(old)==batch}

def pack(result,mode):
    raw=canonical(result)
    require(len(raw)<=MAX_RAW,"RESOURCE_LIMIT","DFCS control frame too large; use authorized stream")
    stored=zlib.compress(raw,3) if mode=="UD" else raw
    return raw,stored,hashlib.sha256(raw).hexdigest()

def unpack(data,mode,rawsize,digest):
    require(type(rawsize) is int and 0<rawsize<=MAX_RAW and isinstance(data,bytes),
            "DELIVERY_CORRUPT","Invalid queued data size")
    try:
        if mode=="UD":
            d=zlib.decompressobj();raw=d.decompress(data,rawsize+1)
            require(d.eof and not d.unused_data and not d.unconsumed_tail,
                    "DELIVERY_CORRUPT","Invalid compressed frame")
        else:raw=data
        require(len(raw)==rawsize,"DELIVERY_CORRUPT","Queued length mismatch")
        require(digest is None or hashlib.sha256(raw).hexdigest()==digest,
                "DELIVERY_CORRUPT","Queued digest mismatch")
        return json.loads(raw)
    except (zlib.error,ValueError,UnicodeError) as e:
        raise Fault("DELIVERY_CORRUPT","Invalid queued payload") from e

class Pool:
    def __init__(self,db,scope):
        require(isinstance(scope,Scope),"INVALID_SCOPE","Verified pool scope required")
        require(db.in_transaction,"INVALID_TRANSACTION","DFCS requires a serialized transaction")
        self.db=db;self.scope=scope
    def receipt(self,did,fingerprint):
        row=self.db.execute("SELECT did,mode,state,due,expires,attempts,raw_size,stored_size,fingerprint FROM dfcs_delivery WHERE "+WHERE+" AND did=?",(*self.scope.args(),did)).fetchone()
        if row:
            require(row[8]==fingerprint,"DELIVERY_CONFLICT","Delivery ID reused with different request")
            return dict(delivery_id=row[0],mode=row[1],state=row[2],due=row[3],expires=row[4],
                        attempts=row[5],raw_bytes=row[6],stored_bytes=row[7],rwxd=self.scope.rwxd,duplicate=True)
        # Existing unique(sid,did) spans pools. Do not reveal the other scope or data.
        require(not self.db.execute("SELECT 1 FROM dfcs_delivery WHERE sid=? AND did=?",(self.scope.sid,did)).fetchone(),
                "DELIVERY_CONFLICT","Delivery ID unavailable in this pool")
    def enqueue(self,did,mode,fingerprint,source,created,due,expires,result,cap,entries):
        require(mode in ("UD","GT") and all(math.isfinite(x) for x in (created,due,expires))
                and created<=due<expires,"INVALID_DELIVERY","Invalid delivery interval")
        previous=self.receipt(did,fingerprint)
        if previous is not None:return previous
        raw,stored,digest=pack(result,mode)
        count,used=self.db.execute("SELECT COUNT(*),COALESCE(SUM(CASE WHEN data IS NOT NULL THEN stored_size ELSE 0 END),0) FROM dfcs_delivery").fetchone()
        require(count<entries and used+len(stored)<=cap,"RESOURCE_LIMIT","DFCS queue full; acknowledge or wait for expiry")
        self.db.execute("""INSERT INTO dfcs_delivery(sid,tecc,policy,rwxd,did,mode,fingerprint,source,created,due,expires,state,data,raw_size,stored_size,data_sha256)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?)""",(*self.scope.args(),did,mode,fingerprint,source,created,due,expires,stored,len(raw),len(stored),digest))
        return dict(delivery_id=did,mode=mode,state="pending",due=due,expires=expires,rwxd=self.scope.rwxd,
                    raw_bytes=len(raw),stored_bytes=len(stored),attempts=0,duplicate=False)
    def candidates(self,mode,now,n):
        # Bounded descriptors first: never load all stored blobs into memory.
        return self.db.execute("SELECT seq,did,expires,attempts,raw_size,source,created,data_sha256 FROM dfcs_delivery WHERE "+WHERE+
            " AND mode=? AND state IN ('pending','delivered') AND due<=? ORDER BY due,seq LIMIT ?",
            (*self.scope.args(),mode,now,n)).fetchall()
    def payload(self,seq,mode,rawsize,digest):
        row=self.db.execute("SELECT data FROM dfcs_delivery WHERE "+WHERE+" AND seq=?",(*self.scope.args(),seq)).fetchone()
        require(row is not None,"DELIVERY_NOT_FOUND","Delivery unavailable in this pool")
        return unpack(row[0],mode,rawsize,digest)
    def delivered(self,seq,now):
        cur=self.db.execute("UPDATE dfcs_delivery SET state='delivered',attempts=attempts+1,delivered=COALESCE(delivered,?) WHERE "+WHERE+
             " AND seq=? AND state IN ('pending','delivered') AND expires>?",(now,*self.scope.args(),seq,now))
        require(cur.rowcount==1,"DELIVERY_NOT_READY","Delivery expired or changed")
    def ack(self,did,now):
        row=self.db.execute("SELECT state,expires FROM dfcs_delivery WHERE "+WHERE+" AND did=?",(*self.scope.args(),did)).fetchone()
        require(row,"DELIVERY_NOT_FOUND","Delivery unavailable in this pool")
        require(row[0] in ("delivered","acked") and row[1]>now,"DELIVERY_NOT_READY","Delivery not received or expired")
        if row[0]=="delivered":
            self.db.execute("UPDATE dfcs_delivery SET state='acked',data=NULL,acked=? WHERE "+WHERE+" AND did=?",(now,*self.scope.args(),did))
        return row[0]=="acked"

def stats(db,grant):
    ceiling=mask(grant["rwxd"])
    permitted=[format(i,"04b") for i in range(1,16) if i&ceiling==i]
    slots=",".join("?" for _ in permitted)
    rows=db.execute("SELECT rwxd,state,mode,COUNT(*),COALESCE(SUM(CASE WHEN data IS NOT NULL THEN stored_size ELSE 0 END),0),COALESCE(SUM(attempts),0),COALESCE(SUM(raw_size),0),COALESCE(SUM(stored_size),0),COUNT(delivered),COALESCE(SUM(CASE WHEN delivered IS NOT NULL THEN MAX(0,delivered-created)*1000 ELSE 0 END),0),COALESCE(SUM(CASE WHEN delivered IS NOT NULL THEN MAX(0,delivered-due)*1000 ELSE 0 END),0) FROM dfcs_delivery WHERE sid=? AND tecc=? AND policy=? AND rwxd IN ("+slots+") GROUP BY rwxd,state,mode",
                    (grant["session_id"],grant["tecc"],grant["policy_version"],*permitted)).fetchall() if permitted else []
    pools=[dict(rwxd=format(i,"04b"),accessible=bool(i and i&ceiling==i),entries=0,bytes=0,states={},attempts=0,raw_bytes=0,stored_bytes=0,modes={},first_delivery_samples=0,first_delivery_total_ms=0.0,due_wait_total_ms=0.0) for i in range(16)]
    for code,state,mode,count,size,attempts,raw,stored,samples,delivery_ms,wait_ms in rows:
        i=mask(code);x=pools[i]
        if not x["accessible"]:continue
        x["entries"]+=count;x["bytes"]+=size;x["states"][state]=x["states"].get(state,0)+count
        x["modes"][mode]=x["modes"].get(mode,0)+count
        x["first_delivery_samples"]+=samples;x["first_delivery_total_ms"]+=delivery_ms;x["due_wait_total_ms"]+=wait_ms
        x["attempts"]+=attempts;x["raw_bytes"]+=raw;x["stored_bytes"]+=stored
    for x in pools:
        n=x["first_delivery_samples"]
        x["first_delivery_mean_ms"]=round(x.pop("first_delivery_total_ms")/n,3) if n else None
        x["due_wait_mean_ms"]=round(x.pop("due_wait_total_ms")/n,3) if n else None
        x.pop("first_delivery_total_ms",None);x.pop("due_wait_total_ms",None)
    return pools
