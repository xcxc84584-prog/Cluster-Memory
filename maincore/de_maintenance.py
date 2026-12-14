"""Bounded reference maintenance. Never deletes index records, receipts or texts."""
import datetime,time
from common import require
from security_wire import mask
from .security import schema
from .abc_admission import authenticate
from .managed_owner import load
from . import b_policy,de_index,trlog_store,session_activity_task as activity
def execute(c,r):
    require(r["payload"]=={},"INVALID_REQUEST","Index maintenance takes no payload")
    schema(c);c.execute("BEGIN IMMEDIATE");pol=load(c)
    require(pol.get("maintenance_enabled") is True and pol.get("index_management_enabled") is True,"FEATURE_DISABLED","Owner must enable maintenance and index management")
    sid,rid,trace,row,env=authenticate(c,r,pol);cap=mask(row[2])&mask(pol["max_rwxd"])
    require(cap&6==6,"ACCESS_DENIED","Index maintenance requires W and X")
    b_policy.effective(pol,"MainCore","maintenance.index.tick",cap,6,r)
    require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","Maintenance request already accepted")
    require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<4096,"RESOURCE_LIMIT","Session request quota")
    activity.consume(c,sid);de_index.tables(c)
    c.execute("CREATE TABLE IF NOT EXISTS de_maintenance_state(job TEXT PRIMARY KEY,cursor INTEGER NOT NULL,last_run REAL NOT NULL,runs INTEGER NOT NULL)")
    old=c.execute("SELECT cursor,last_run,runs FROM de_maintenance_state WHERE job='inactive-refs'").fetchone() or (0,0,0)
    now=time.time();cfg=trlog_store.config(c);interval=cfg["maintenance_interval_seconds"];batch=cfg["maintenance_batch"]
    require(now>=old[1],"CLOCK_ROLLBACK","Maintenance clock moved behind last run")
    due=old[1]+interval
    c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,r["operation"],row[3]))
    if now<due:return dict(state="NOT_DUE",next_due=due,runs=old[2],scanned=0,removed=0)
    # Only inspect a bounded rowid page. Restart at zero after the end of a sweep.
    rows=c.execute("SELECT rowid,plugin,actor,iid,did,rev FROM de_ref WHERE rowid>? ORDER BY rowid LIMIT ?",(old[0],batch)).fetchall()
    removed=0
    for key,plugin,actor,iid,did,rev in rows:
        if not de_index.active(c,(plugin,actor),did,rev):
            removed+=c.execute("DELETE FROM de_ref WHERE rowid=?",(key,)).rowcount
    cursor=rows[-1][0] if len(rows)==batch else 0
    authenticate(c,r,pol)
    c.execute("INSERT INTO de_maintenance_state VALUES('inactive-refs',?,?,?) ON CONFLICT(job) DO UPDATE SET cursor=excluded.cursor,last_run=excluded.last_run,runs=excluded.runs",(cursor,now,old[2]+1))
    trlog_store.append(c,[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="MAINTENANCE",plugin="MainCore",task_id="MC-DE-MAINTENANCE",ec_id=r["operation"],phase="COMMIT",status="success",code="OK",account=pol["principal"],ip=None,request_id=rid,trace_id=trace,scanned=len(rows),removed=removed)])
    return dict(state="COMPLETED",next_due=now+interval,runs=old[2]+1,scanned=len(rows),removed=removed,cursor=cursor)
