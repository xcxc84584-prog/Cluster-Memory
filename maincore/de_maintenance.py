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

def begin(c,key,generation,ticket,version):
    row=c.execute("SELECT generation FROM de_maintenance WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",key).fetchone()
    require(row is None or row[0]<=generation,"GENERATION_CONFLICT","Newer maintenance generation")
    if row is None:
        require(c.execute("SELECT count(*) FROM de_maintenance").fetchone()[0]<MAX_TICKETS,
                "RESOURCE_LIMIT","Maintenance ticket capacity")
    c.execute("""INSERT INTO de_maintenance VALUES(?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(s,f,plugin,scope,iid) DO UPDATE SET generation=excluded.generation,
      ticket=excluded.ticket,metadata_v=excluded.metadata_v,state=excluded.state,
      reason=excluded.reason,updated=excluded.updated""",
      (*key,generation,ticket,version,"PENDING","VALIDATION",int(time.time())))

def check(c,key,generation,ticket,version):
    row=c.execute("SELECT generation,ticket,metadata_v,state FROM de_maintenance WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",key).fetchone()
    require(row==(generation,ticket,version,"PENDING"),"GENERATION_CONFLICT","Maintenance ticket superseded")

def finish(c,key,generation,ticket,version,state,reason):
    require(state in ("KEEP","REPAIRED","QUARANTINED","RETRY"),"INVALID_REQUEST","Maintenance terminal state")
    check(c,key,generation,ticket,version)
    c.execute("UPDATE de_maintenance SET state=?,reason=?,updated=? WHERE s=? AND f=? AND plugin=? AND scope=? AND iid=?",
              (state,reason,int(time.time()),*key))
