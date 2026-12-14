"""MainCore-owned mapping from declaration scope to reserved ABC resource.
No agent-facing provisioning route.
"""
from common import require

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_managed_binding(
      eid TEXT NOT NULL,tecc TEXT NOT NULL,plugin TEXT NOT NULL,scope TEXT NOT NULL,
      policy_version INTEGER NOT NULL,s TEXT NOT NULL,f TEXT NOT NULL,
      PRIMARY KEY(eid,tecc,plugin,scope),UNIQUE(s,f))""")

    # Reservation survives normal administrative unbinding or rebinding.
    c.execute("CREATE TABLE IF NOT EXISTS de_managed_reserved(s TEXT NOT NULL,f TEXT NOT NULL,PRIMARY KEY(s,f))")
    c.execute("INSERT OR IGNORE INTO de_managed_reserved SELECT s,f FROM de_managed_binding")
    for op in ("INSERT","UPDATE","DELETE"):
        ref="OLD" if op=="DELETE" else "NEW"
        c.execute("CREATE TRIGGER IF NOT EXISTS de_reserve_"+op.lower()+" AFTER "+op+" ON de_managed_binding BEGIN INSERT OR IGNORE INTO de_managed_reserved VALUES("+ref+".s,"+ref+".f); END")

def binding(c,eid,tecc,plugin,scope):
    return c.execute("SELECT policy_version,s,f FROM de_managed_binding WHERE eid=? AND tecc=? AND plugin=? AND scope=?",(eid,tecc,plugin,scope)).fetchone()

def reserved(c,s,f):
    for table in ("de_managed_reserved","de_managed_binding"):
        if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            if c.execute("SELECT 1 FROM "+table+" WHERE s=? AND f=?",(s,f)).fetchone():return True
    return False

def check_raw(c,s,f,guard):
    require(not reserved(c,s,f) or guard is not None,"ACCESS_DENIED","Managed declaration resource requires DE event chain")

def target_schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_instance_target(
      eid TEXT NOT NULL,tecc TEXT NOT NULL,plugin TEXT NOT NULL,scope TEXT NOT NULL,
      policy_version INTEGER NOT NULL,s TEXT NOT NULL,f TEXT NOT NULL,
      PRIMARY KEY(eid,tecc,plugin,scope,s,f))""")

def check_target(c,eid,tecc,plugin,scope,version,s,f):
    require(not reserved(c,s,f),"ACCESS_DENIED","Reserved metadata is not a source")
    require(c.execute("SELECT 1 FROM de_instance_target WHERE eid=? AND tecc=? AND plugin=? AND scope=? AND policy_version=? AND s=? AND f=?",
                       (eid,tecc,plugin,scope,version,s,f)).fetchone() is not None,
            "ACCESS_DENIED","Source byte-gap binding not approved")
