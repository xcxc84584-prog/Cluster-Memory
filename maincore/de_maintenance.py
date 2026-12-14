"""Advisory durable maintenance tickets, not authority or a repair receipt.
All calls run inside MainCore's authenticated writer transaction.
"""
import time
from common import require
MAX_TICKETS=4096

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_maintenance(
      s TEXT NOT NULL,f TEXT NOT NULL,plugin TEXT NOT NULL,scope TEXT NOT NULL,
      iid TEXT NOT NULL,generation INTEGER NOT NULL,ticket TEXT NOT NULL,
      metadata_v TEXT NOT NULL,state TEXT NOT NULL,reason TEXT NOT NULL,
      updated INTEGER NOT NULL,PRIMARY KEY(s,f,plugin,scope,iid))""")
    cols={row[1] for row in c.execute("PRAGMA table_info(de_maintenance)")}
    for col in ("operation_id","plan_digest"):
        if col not in cols:c.execute("ALTER TABLE de_maintenance ADD COLUMN "+col+" TEXT")

def begin(c,key,generation,ticket,version):
    row=c.execute("SELECT generation FROM de_maintenance WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",key).fetchone()
    require(row is None or row[0]<=generation,"GENERATION_CONFLICT","Newer maintenance generation")
    if row is None:
        require(c.execute("SELECT count(*) FROM de_maintenance").fetchone()[0]<MAX_TICKETS,
                "RESOURCE_LIMIT","Maintenance ticket capacity")
    c.execute("""INSERT INTO de_maintenance(s,f,plugin,scope,iid,generation,ticket,metadata_v,state,reason,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(s,f,plugin,scope,iid) DO UPDATE SET generation=excluded.generation,
      ticket=excluded.ticket,metadata_v=excluded.metadata_v,state=excluded.state,
      reason=excluded.reason,updated=excluded.updated,operation_id=NULL,plan_digest=NULL""",
      (*key,generation,ticket,version,"PENDING","VALIDATION",int(time.time())))

def check(c,key,generation,ticket,version):
    row=c.execute("SELECT generation,ticket,metadata_v,state FROM de_maintenance WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",key).fetchone()
    require(row==(generation,ticket,version,"PENDING"),"GENERATION_CONFLICT","Maintenance ticket superseded")

def finish(c,key,generation,ticket,version,state,reason):
    require(state in ("KEEP","REPAIRED","QUARANTINED","RETRY"),"INVALID_REQUEST","Maintenance terminal state")
    check(c,key,generation,ticket,version)
    c.execute("UPDATE de_maintenance SET state=?,reason=?,updated=? WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",
              (state,reason,int(time.time()),*key))

def record_plan(c,key,generation,ticket,version,operation_id,plan_digest):
    check(c,key,generation,ticket,version)
    c.execute("UPDATE de_maintenance SET operation_id=?,plan_digest=? WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",
              (operation_id,plan_digest,*key))

def recovery_candidate(c,key,generation,operation_id):
    row=c.execute("SELECT generation,ticket,metadata_v,state,operation_id,plan_digest FROM de_maintenance WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",key).fetchone()
    if row is None or row[0]!=generation or row[3] not in ("PENDING","REPAIRED") or row[4]!=operation_id or not row[5]:
        return None
    return row

def recover(c,key,candidate):
    row=recovery_candidate(c,key,candidate[0],candidate[4])
    require(row==candidate,"GENERATION_CONFLICT","Maintenance recovery ticket changed")
    c.execute("UPDATE de_maintenance SET state='REPAIRED',reason='VERIFIED',updated=? WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",
              (int(time.time()),*key))
