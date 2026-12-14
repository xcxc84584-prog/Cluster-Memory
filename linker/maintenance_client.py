"""Foreground scheduler orchestration through the existing signed Linker route."""
import time,sys,json
from common import call,require

def execute(action,session):
    require(action in ("tick","status","serve"),"INVALID_REQUEST","Unknown maintenance action")
    if action!="serve":return call("G","maintenance."+action,{},session=session)
    # Pin the caller session. Never reread another session or silently enroll/renew.
    # On failure stop; a new operator invocation can check durable status.
    last=None
    try:
        while True:
            last=call("G","maintenance.tick",{},session=session)
            print(json.dumps(last,separators=(",",":")),file=sys.stderr,flush=True)
            time.sleep(max(15,min(3600,last["next_due"]-time.time())))
    except KeyboardInterrupt:
        return {"state":"STOPPED","last":last}
