"""Describe implementation availability, never grant permissions."""
from ..runtime import load_contract, run, CP, VU, TrLog

def AE():
    plugin, contract = load_contract()
    return {"schema": contract["capability_contract"], "version": plugin["version"],
            "mode": "metadata-only", "runtime_ready": False, "execution_authority": False,
            "capabilities": {name: {"available": False, "code": "NOT_CONNECTED"}
                             for name in contract["capabilities"]}}

def execute(r):
    return run(r, "UI_T002", "capabilities.describe", AE)
