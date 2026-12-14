"""RDS control wire; no client-provided history, origin proofs or grants."""
import re
from common import require
from linker.abc_wire import exact,revision
ACTIONS=("instance.rds.begin","instance.rds.ack","instance.rds.rollback","instance.rds.end")
def token(x):
    require(type(x) is str and re.fullmatch("[0-9a-f]{32}",x) is not None,"INVALID_REQUEST","RDS identifier")
    return x
def control(action,b):
    require(action in ACTIONS,"UNSUPPORTED_OPERATION","RDS control")
    if action=="instance.rds.begin":exact(b,())
    elif action=="instance.rds.end":exact(b,("session",));token(b["session"])
    else:
        exact(b,("session","receipt","digest"))
        token(b["session"]);token(b["receipt"]);revision(b["digest"])
    return 8
