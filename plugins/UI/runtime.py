"""Host-local metadata only; no core state, grants or network."""
import datetime
import json
import sys
import time
from pathlib import Path
from common import Fault, require

ROOT = Path(__file__).resolve().parent

def load_contract():
    try:
        plugin = json.loads((ROOT / "Plugin.json").read_text(encoding="utf-8"))
        contract = json.loads((ROOT / "SubCore/contract.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Fault("CATALOG_INVALID", "UI contract unavailable") from exc
    require(plugin.get("id") == "UI" and plugin.get("protocol") == "linker/1"
            and plugin.get("execution_authority") is False
            and contract.get("plugin") == "UI"
            and contract.get("contract") == "ui-resources/1",
            "CATALOG_INVALID", "Invalid UI contract")
    return plugin, contract

def CP(r, operation):
    require(r.get("protocol") == "linker/1" and r.get("target") == "UI"
            and r.get("operation") == operation and r.get("payload") == {},
            "INVALID_REQUEST", "Expected empty UI metadata request")
    require(set(r) == {"protocol", "target", "operation", "payload", "request_id", "trace_id"},
            "ACCESS_DENIED", "UI metadata cannot accept authorization or delegation")

def VU(r):
    require(all(type(r.get(k)) is str and 0 < len(r[k]) <= 128
                for k in ("request_id", "trace_id")),
            "INVALID_REQUEST", "Invalid UI correlation ID")
    return "STRUCTURE_ONLY"

def TrLog(r, task, phase, status, code, start, vu_code):
    # No initialized MainCore is required for static assets. Not a durable audit.
    event = dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 component="UI", task_id=task, phase=phase, status=status,
                 code=code, vu_code=vu_code, duration_ms=round((time.perf_counter()-start)*1000, 3),
                 audit_state="LOCAL_DIAGNOSTIC_ONLY")
    # Correlation IDs are returned by the enclosing Linker envelope, not logged raw.
    return event

def run(r, task, operation, ae):
    start = time.perf_counter()
    phase, vu = "CP", None
    try:
        CP(r, operation)
        phase = "VU"
        vu = VU(r)
        phase = "AE"
        result = ae()
    except Fault as exc:
        print(json.dumps(TrLog(r, task, phase, "error", exc.code, start, vu)), file=sys.stderr)
        raise
    result["diagnostic"] = TrLog(r, task, "COMPLETE", "success", "OK", start, vu)
    return result
