"""MC-TRLOG-CONFIG: signed non-security configuration only; no policy mutation."""
import datetime as dt
import json
import time
from common import require
from security_wire import mask
from .security import schema
from . import session_activity_task as activity
from .abc_admission import authenticate
from . import trlog_store as store,b_policy

def CP(p):
    require(set(p)=={"key","value"} and type(p["key"]) is str and p["key"] in store.BOUNDS,
            "CONFIG_NOT_ALLOWED", "Only registered non-security parameters can be adjusted")
    lo,hi = store.BOUNDS[p["key"]]
    require(type(p["value"]) is int and lo <= p["value"] <= hi, "INVALID_ARGUMENT", f"value must be {lo}..{hi}")
    return p["key"],p["value"]

def AE(c,r,pol):
    key,value=CP(r["payload"])
    schema(c)
    c.execute("BEGIN IMMEDIATE")
    live=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
    pol=dict(pol,**live)
    sid,rid,trace,row,env=authenticate(c,r,pol)
    require(mask(row[2]) & mask(pol["max_rwxd"]) & 4 == 4, "ACCESS_DENIED", "Configuration requires W")
    b_policy.effective(pol,"MainCore","log.config.set",mask(row[2])&mask(pol["max_rwxd"]),4,r)
    require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),
            "REPLAY_DENIED", "Request already accepted")
    require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<4096,
            "RESOURCE_LIMIT", "Session request quota")
    activity.consume(c,sid)
    c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,r["operation"],row[3]))
    before=store.config(c)[key]
    c.execute("INSERT INTO trlog_config VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(key,value))
    store.append(c,[dict(timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),type="USER_OPERATION",
        plugin="MainCore",task_id="MC-TRLOG-CONFIG",request_id=rid,trace_id=trace,account=pol["principal"],
        ip=None,status="success",rwxd="0100",key=key,before=before,after=value)])
    return {"key":key,"value":value,"previous":before,"policy_version":pol["policy_version"]}
