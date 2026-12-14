"""Optional Linker one-shot metadata endpoint."""
from common import require, read_req, reply, emit
from .tasks.UI_T001 import execute as manifest
from .tasks.UI_T002 import execute as capabilities

ROUTES = {"assets.manifest": manifest, "capabilities.describe": capabilities}

def dispatch(r):
    require(r.get("target") == "UI" and r.get("operation") in ROUTES,
            "UNSUPPORTED_OPERATION", "Unknown UI metadata operation")
    return ROUTES[r["operation"]](r)

if __name__ == "__main__":
    r = read_req()
    emit(reply(r, lambda: dispatch(r)))
