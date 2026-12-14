"""Maintenance watch wire: scoped polling and one signed worker tick."""
from common import require
from linker.abc_wire import exact,text_id,revision
ACTIONS=("instance.watch.scan","instance.watch.run","instance.watch.stats")
def validate(action,b):
    require(action in ACTIONS,"UNSUPPORTED_OPERATION","Watch action")
    if action=="instance.watch.scan":
        exact(b,(),("limit","cursor"))
        n=b.get("limit",8)
        require(type(n) is int and 1<=n<=16,"RESOURCE_LIMIT","Watch page")
        if b.get("cursor") is not None:
            cur=b["cursor"];exact(cur,("after","V"));text_id(cur["after"]);revision(cur["V"])
    else:exact(b,())
    return 5 if action=="instance.watch.run" else 8
