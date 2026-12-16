"""MainCore activity certificate lifecycle, inside the caller's authority transaction.

Admission is not task completion. Heartbeats/status/checks never extend a certificate.
All times are UTC epoch seconds. No permission escalation or automatic renewal.
"""
from common import require
import time
from security_wire import mask

IDLE_SECONDS=3600
ABSOLUTE_SECONDS=86400
REQUEST_BUDGET=4096
G_NEED={"format.declare":4,"format.list":8,"format.inspect":8,
        "space.mount":14,"space.probe":10,"space.list":8,"space.inspect":8,
        "space.unmount":4,"space.owner.mount":8,"space.owner.unmount":8,"space.owner.children":8,"space.test":10,"native.list":8,"native.read":8,
        "native.stream":8,"native.revision":8,"native.range":8,"native.create":4,"native.replace":4,"native.patch":4,"native.delete":1,"resource.snapshot":8,"resource.stream":8,
        "dfcs.poll":8,"dfcs.ack":8,"dfcs.stats":8,"maintenance.tick":6,"maintenance.status":6,"de.snapshot":8}
DIAGNOSTIC={"native.list","native.read","native.stream","native.revision","native.range","dfcs.poll","dfcs.ack","dfcs.stats"}

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS session_activity(
        sid TEXT PRIMARY KEY, opened REAL NOT NULL, last_admitted REAL NOT NULL,
        admissions INTEGER NOT NULL, request_budget INTEGER NOT NULL,
        idle_seconds INTEGER NOT NULL)""")

def issue(c,sid,now):
    c.execute("INSERT INTO session_activity VALUES(?,?,?,0,?,?)",
              (sid,now,now,REQUEST_BUDGET,IDLE_SECONDS))

def read(c,sid):
    return c.execute("SELECT opened,last_admitted,admissions,request_budget,idle_seconds FROM session_activity WHERE sid=?",(sid,)).fetchone()

def VU(c,sid,now):
    a=read(c,sid)
    if a is None:return None
    require(now>=a[1],"CLOCK_ROLLBACK","Authority clock moved behind recorded activity")
    require(now-a[1]<a[4],"SESSION_DORMANT","Idle certificate; run cm auth open for fresh proof")
    return a

def consume(c,sid,now=None):
    now=time.time() if now is None else now
    a=VU(c,sid,now)
    if a is None:return
    require(a[2]<a[3],"SESSION_BUDGET_EXHAUSTED","Admission budget exhausted; run cm auth open")
    c.execute("UPDATE session_activity SET last_admitted=?,admissions=admissions+1 WHERE sid=?",(now,sid))

def validate_g(c,sid,r,row,pol):
    if read(c,sid) is None:return
    op=r["operation"]
    require(op in G_NEED,"UNSUPPORTED_OPERATION","Unknown G admission")
    need=G_NEED[op]
    from linker.external_policy_wire import delete_ceiling
    cap=mask(pol["max_rwxd"])|(1 if op=="native.delete" and delete_ceiling(pol) else 0)
    require(mask(row[2])&cap&need==need,"ACCESS_DENIED","G admission permission")
    if op in DIAGNOSTIC:
        require(pol.get("diagnostic") is True,"ACCESS_DENIED","Diagnostic route disabled")

def status(c,sid,expires):
    a=read(c,sid)
    if a is None:return {"mode":"fixed","absolute_expires":expires}
    return {"mode":"activity","opened":a[0],"last_admitted":a[1],"admissions":a[2],
            "request_budget":a[3],"remaining_requests":max(0,a[3]-a[2]),
            "idle_expires":min(expires,a[1]+a[4]),"absolute_expires":expires,
            "state":"EXHAUSTED" if a[2]>=a[3] else "ACTIVE"}

