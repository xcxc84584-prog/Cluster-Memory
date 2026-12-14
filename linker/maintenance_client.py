"""Foreground scheduler orchestration through the existing signed Linker route."""
import time,sys,json
from common import call,require

def execute(action,session):
    require(action in ("tick","status","serve","index-tick"),"INVALID_REQUEST","Unknown maintenance action")
    if action=="index-tick":return call("MainCore","maintenance.index.tick",{},session=session)
    if action!="serve":return call("G","maintenance."+action,{},session=session)
    # Pin the caller session. Never reread another session or silently enroll/renew.
    # On failure stop; a new operator invocation can check durable status.
    last=None
    try:
        while True:
            last=call("G","maintenance.tick",{},session=session)
            pol=call("MainCore","policy.get",{})
            if pol.get("index_management_enabled") is True:
                last["index"]=call("MainCore","maintenance.index.tick",{},session=session)
            print(json.dumps(last,separators=(",",":")),file=sys.stderr,flush=True)
            time.sleep(max(15,min(3600,min(last["next_due"],last.get("index",{}).get("next_due",last["next_due"]))-time.time())))
    except KeyboardInterrupt:
        return {"state":"STOPPED","last":last}
