"""MainCore private storage helpers; compact encoding without deleting audit events."""
import json
from common import require

DEFAULTS = {"page_size": 20, "stats_scan": 1000, "maintenance_interval_seconds": 60, "maintenance_batch": 64}
BOUNDS = {"page_size": (1, 200), "stats_scan": (1, 5000), "maintenance_interval_seconds": (15, 3600), "maintenance_batch": (1, 256)}
SCAN_MAX = 5000
REPLY_BYTES = 1_000_000

def schema(c):
    c.execute("CREATE TABLE IF NOT EXISTS trlog_config (key TEXT PRIMARY KEY, value INTEGER NOT NULL)")
    c.execute("CREATE INDEX IF NOT EXISTS logs_event_id ON logs(event,id)")

def config(c):
    values=dict(c.execute("SELECT key,value FROM trlog_config"))
    return dict(DEFAULTS, **{k:v for k,v in values.items() if k in BOUNDS and type(v) is int and BOUNDS[k][0]<=v<=BOUNDS[k][1]})

def append(c, events):
    require(type(events) is list and len(events) <= 256, "RESOURCE_LIMIT", "At most 256 events per batch")
    rows = []
    for event in events:
        require(type(event) is dict and type(event.get("timestamp")) is str and type(event.get("type")) is str,
                "INVALID_LOG", "Log event requires timestamp and type")
        rows.append((event["timestamp"], event["type"],
                     json.dumps(event, ensure_ascii=True, separators=(",", ":"))))
    c.executemany("INSERT INTO logs(ts,event,body) VALUES(?,?,?)", rows)
    return {"accepted": len(rows)}

def scan(c, p, default, ceiling):
    require(set(p) <= {"limit","before","event","plugin","trace_id","bucket_seconds"},
            "INVALID_ARGUMENT", "Unknown log query parameter")
    limit = p.get("limit", default)
    before = p.get("before")
    require(type(limit) is int and 1 <= limit <= ceiling, "INVALID_ARGUMENT", f"limit must be 1..{ceiling}")
    require(before is None or type(before) is int and 0 < before <= 2**63-1,
            "INVALID_ARGUMENT", "before must be a positive log cursor")
    for k in ("event","plugin","trace_id"):
        require(k not in p or type(p[k]) is str and 0 < len(p[k]) <= 128,
                "INVALID_ARGUMENT", f"Invalid {k} filter")
    where, args = [], []
    if before is not None: where.append("id < ?"); args.append(before)
    if "event" in p: where.append("event = ?"); args.append(p["event"])
    sql = "SELECT id,body FROM logs" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"
    return c.execute(sql, (*args, SCAN_MAX+1)), limit

def matches(p, e):
    return all(k not in p or e.get(k) == p[k] for k in ("plugin","trace_id"))
