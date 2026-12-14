"""MainCore-owned mapping from declaration scope to reserved ABC resource.
No agent-facing provisioning route.
"""
from common import require

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_managed_binding(
      eid TEXT NOT NULL,tecc TEXT NOT NULL,plugin TEXT NOT NULL,scope TEXT NOT NULL,
      policy_version INTEGER NOT NULL,s TEXT NOT NULL,f TEXT NOT NULL,
      PRIMARY KEY(eid,tecc,plugin,scope),UNIQUE(s,f))""")

def binding(c,eid,tecc,plugin,scope):
    return c.execute("SELECT policy_version,s,f FROM de_managed_binding WHERE eid=? AND tecc=? AND plugin=? AND scope=?",(eid,tecc,plugin,scope)).fetchone()

def reserved(c,s,f):
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='de_managed_binding'").fetchone():return False
    return c.execute("SELECT 1 FROM de_managed_binding WHERE s=? AND f=?",(s,f)).fetchone() is not None

def check_raw(c,s,f,guard):
    require(not reserved(c,s,f) or guard is not None,"ACCESS_DENIED","Managed declaration resource requires DE event chain")
