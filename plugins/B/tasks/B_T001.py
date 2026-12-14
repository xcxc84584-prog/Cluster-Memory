"""B stage 01: fail-closed contract; no policy or storage access."""
from common import Fault, require
from linker.abc_wire import location

def CP(p):
    require(type(p) is dict and "location_code" in p,"INVALID_REQUEST","Location code required")
    location(p["location_code"])

def VU(p):
    CP(p)
    raise Fault("AUTHORIZATION_UNAVAILABLE","B authorization not implemented")

def AE(p):
    raise Fault("AUTHORIZATION_UNAVAILABLE","No resource permit issued")

def TrLog(status):
    return dict(task="B_T001",status=status,executed=False,audit="NOT_CONNECTED")

def execute(p):
    VU(p)
    return AE(p)
