"""C stage 01: fail-closed locator contract; no source access."""
from common import Fault, require
from linker.abc_wire import location

def CP(p):
    require(type(p) is dict and "location_code" in p,"INVALID_REQUEST","Location code required")
    location(p["location_code"])

def VU(p):
    CP(p)
    raise Fault("PERMIT_VERIFICATION_UNAVAILABLE","No B permit verifier")

def AE(p):
    raise Fault("LOCATOR_UNAVAILABLE","Native locator not implemented")

def TrLog(status):
    return dict(task="C_T001",status=status,executed=False,audit="NOT_CONNECTED")

def execute(p):
    VU(p)
    return AE(p)
