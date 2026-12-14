"""MC-TRLOG-QUERY: CP -> VU (MainCore principal gate) -> AE -> caller receipt."""
import json
from common import require
from . import trlog_store as store

def CP(p):
    require("bucket_seconds" not in p, "INVALID_ARGUMENT", "bucket_seconds is for statistics")
    return p

def AE(c, p):
    rows, limit = store.scan(c, CP(p), store.config(c)["page_size"], 200)
    result, consumed, cursor, size, more = [], 0, None, 0, False
    for rid, body in rows:
        if consumed >= store.SCAN_MAX or len(result) >= limit:
            more = True
            break
        event = json.loads(body)
        if store.matches(p, event):
            n = len(body.encode("utf-8")) + 64
            if size + n > store.REPLY_BYTES:
                require(result, "LOG_EVENT_TOO_LARGE", "Single event exceeds query response budget")
                more = True
                break
            result.append(event)
            size += n
        consumed += 1
        cursor = rid
    return {"events": result, "scanned": consumed, "next_before": cursor if more else None, "has_more": more}
