"""MC-TRLOG-STATS: bounded UTC time series, no unbounded in-memory aggregation."""
import datetime as dt
import json
import math
from common import require
from . import trlog_store as store

def CP(p):
    n = p.get("bucket_seconds", 60)
    require(type(n) is int and 1 <= n <= 86400, "INVALID_ARGUMENT", "bucket_seconds must be 1..86400")
    return n

def AE(c, p):
    bucket = CP(p)
    rows, limit = store.scan(c, p, store.config(c)["stats_scan"], 5000)
    groups, scanned, matched, cursor, more, invalid = {}, 0, 0, None, False, 0
    for rid, body in rows:
        if scanned >= limit:
            more = True
            break
        cursor, scanned = rid, scanned + 1
        e = json.loads(body)
        if not store.matches(p, e): continue
        matched += 1
        try:
            d = dt.datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
            if d.tzinfo is None: raise ValueError()
            key = int(d.timestamp()) // bucket * bucket
        except (KeyError, ValueError, TypeError, OverflowError, OSError):
            invalid += 1
            continue
        g = groups.setdefault(key, {"count":0, "errors":0, "vu_warnings":0, "performance_count":0,
                                    "duration_sum_ms":0.0, "duration_max_ms":0.0})
        g["count"] += 1
        g["errors"] += int(e.get("type") == "ERROR")
        g["vu_warnings"] += int(e.get("type") == "VU_WARNING")
        v = e.get("duration_ms")
        if e.get("type") == "PERFORMANCE" and type(v) in (int,float) and 0 <= v <= 10**15 and math.isfinite(v):
            g["performance_count"] += 1
            g["duration_sum_ms"] += v
            g["duration_max_ms"] = max(g["duration_max_ms"], v)
    series = []
    for key,g in sorted(groups.items()):
        n = g["performance_count"]
        series.append(dict(g, utc_epoch=key, duration_mean_ms=g["duration_sum_ms"]/n if n else None,
                           anomalous=bool(g["errors"] or g["vu_warnings"])))
    return {"series":series, "scanned":scanned, "matched":matched, "invalid_timestamps":invalid,
            "bucket_seconds":bucket, "has_more":more, "next_before":cursor if more else None}
