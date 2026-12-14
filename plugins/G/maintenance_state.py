"""G-private persistent schedule and result journal; no external path or job input."""
import json,time
from common import require,call
from . import dfcs_pool

def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS maintenance_schedule(
        job TEXT PRIMARY KEY,next_due REAL NOT NULL,last_run REAL NOT NULL,
        runs INTEGER NOT NULL,result TEXT NOT NULL)""")

def record(db):
    row=db.execute("SELECT next_due,last_run,runs,result FROM maintenance_schedule WHERE job='dfcs-expiry'").fetchone()
    return dict(next_due=row[0],last_run=row[1],runs=row[2],result=json.loads(row[3])) if row else dict(next_due=0,last_run=0,runs=0,result=None)

def settings(c):
    p=call("MainCore","log.config.get",{},c.r["trace_id"])
    interval,batch=p["maintenance_interval_seconds"],p["maintenance_batch"]
    require(type(interval) is int and 15<=interval<=3600 and type(batch) is int and 1<=batch<=256,
            "INVALID_CONFIG","Maintenance schedule configuration")
    return interval,batch

def begin(c):
    if not c.db.in_transaction:c.db.execute("BEGIN IMMEDIATE")
    schema(c.db)

def tick(c,recheck):
    begin(c)
    now=time.time();before=record(c.db);interval,batch=settings(c)
    require(now>=before["last_run"],"CLOCK_ROLLBACK","Maintenance clock moved behind last run")
    # Apply a decreased interval at the next tick, without rewriting previous receipts.
    due=min(before["next_due"],before["last_run"]+interval)
    if now<due:
        recheck()
        return dict(before,job="dfcs-expiry",state="NOT_DUE",next_due=due)
    dfcs_pool.schema(c.db)
    result=dfcs_pool.reclaim_batch(c.db,now,c.policy["dfcs_history_ttl"],batch)
    recheck()
    next_due=now+interval
    c.db.execute("""INSERT INTO maintenance_schedule VALUES('dfcs-expiry',?,?,1,?)
       ON CONFLICT(job) DO UPDATE SET next_due=excluded.next_due,last_run=excluded.last_run,runs=runs+1,result=excluded.result""",
       (next_due,now,json.dumps(result,separators=(",",":"))))
    c.log("MAINTENANCE","GMAINT_T001",status="success",job="dfcs-expiry",**result)
    return dict(record(c.db),job="dfcs-expiry",state="COMPLETED")

def status(c):
    begin(c)
    interval,batch=settings(c)
    return dict(record(c.db),job="dfcs-expiry",interval_seconds=interval,batch=batch,
        supported_jobs=["dfcs-expiry"],blocked_jobs={"DE":"authoritative C evidence not connected","FG":"owner-scoped production GC not connected"})
