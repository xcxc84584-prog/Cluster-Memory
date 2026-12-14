"""Bounded advisory change observation and maintenance dispatch ledger.
One coalesced job per instance/session. No source bytes or saved authority.
Caller holds MainCore transaction; observation also holds FG snapshot fence.
"""
import time,secrets
from common import require
from linker.managed_wire import digest
MAX_JOBS=4096
LEASE=60
def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_watch(
      owner TEXT NOT NULL,iid TEXT NOT NULL,generation INTEGER NOT NULL,
      fingerprint TEXT NOT NULL,op TEXT NOT NULL,state TEXT NOT NULL,
      due REAL NOT NULL,expires REAL NOT NULL,lease TEXT,lease_until REAL,
      attempts INTEGER NOT NULL DEFAULT 0,reason TEXT,
      PRIMARY KEY(owner,iid))""")
    c.execute("CREATE INDEX IF NOT EXISTS de_watch_due ON de_watch(owner,state,due,iid)")
def sweep(c,now):
    c.execute("DELETE FROM de_watch WHERE expires<=?",(now,))
    c.execute("UPDATE de_watch SET state='PENDING',lease=NULL,lease_until=NULL WHERE state='RUNNING' AND lease_until<=?",(now,))
def observe(c,owner,iid,generation,stamp,expiry,*,now):
    sweep(c,now)
    require(now<expiry,"SESSION_EXPIRED","Watch session expired")
    fingerprint=digest([generation,stamp])
    row=c.execute("SELECT generation,fingerprint FROM de_watch WHERE owner=? AND iid=?",(owner,iid)).fetchone()
    if row:
        require(row[0]<=generation,"GENERATION_CONFLICT","Watch generation changed")
        if row==(generation,fingerprint):return False
    else:require(c.execute("SELECT count(*) FROM de_watch").fetchone()[0]<MAX_JOBS,"RESOURCE_LIMIT","Watch capacity")
    op="watch-"+secrets.token_hex(24)
    c.execute("""INSERT INTO de_watch(owner,iid,generation,fingerprint,op,state,due,expires)
      VALUES(?,?,?,?,?,'PENDING',?,?) ON CONFLICT(owner,iid) DO UPDATE SET
      generation=excluded.generation,fingerprint=excluded.fingerprint,op=excluded.op,
      state='PENDING',due=excluded.due,expires=excluded.expires,lease=NULL,lease_until=NULL,attempts=0,reason=NULL""",
      (owner,iid,generation,fingerprint,op,now,expiry))
    return True
def claim(c,owner,*,now):
    sweep(c,now)
    row=c.execute("SELECT iid,generation,op,expires FROM de_watch WHERE owner=? AND state IN ('PENDING','RETRY') AND due<=? ORDER BY due,iid LIMIT 1",(owner,now)).fetchone()
    if row is None:return None
    iid,gen,op,expiry=row;lease=secrets.token_hex(16)
    c.execute("UPDATE de_watch SET state='RUNNING',lease=?,lease_until=?,attempts=attempts+1 WHERE owner=? AND iid=?",(lease,min(expiry,now+LEASE),owner,iid))
    return dict(id=iid,expected=gen,operation_id=op,lease=lease)
def check(c,owner,job,*,now):
    row=c.execute("SELECT generation,op,state,lease,lease_until,expires FROM de_watch WHERE owner=? AND iid=?",(owner,job["id"])).fetchone()
    require(row is not None and row[:4]==(job["expected"],job["operation_id"],"RUNNING",job["lease"]) and now<min(row[4],row[5]),"GENERATION_CONFLICT","Watch lease superseded")
def finish(c,owner,job,state,reason,*,now):
    require(state in ("KEEP","REPAIRED","QUARANTINED","RETRY","STALE"),"INVALID_REQUEST","Watch outcome")
    check(c,owner,job,now=now)
    attempts=c.execute("SELECT attempts FROM de_watch WHERE owner=? AND iid=?",(owner,job["id"])).fetchone()[0]
    due=now+min(300,2**min(attempts,8)) if state=="RETRY" else now
    c.execute("UPDATE de_watch SET state=?,reason=?,due=?,lease=NULL,lease_until=NULL WHERE owner=? AND iid=?",(state,reason,due,owner,job["id"]))
def stats(c,owner,*,now):
    sweep(c,now)
    return dict(states=dict(c.execute("SELECT state,count(*) FROM de_watch WHERE owner=? GROUP BY state",(owner,))),capacity=MAX_JOBS)
