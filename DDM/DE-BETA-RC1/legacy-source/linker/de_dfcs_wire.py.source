"""Managed DFCS intent wire. Queue only semantic requests, never data or grants."""
from common import require
from linker.abc_wire import exact,text_id,revision
ACTIONS=("instance.dfcs.submit","instance.dfcs.run","instance.dfcs.ack","instance.dfcs.rollback","instance.dfcs.stats")
def validate(action,b):
    require(action in ACTIONS,"UNSUPPORTED_OPERATION","DFCS control")
    if action=="instance.dfcs.stats":exact(b,());return 8
    if action=="instance.dfcs.submit":
        exact(b,("id","mode","request"),("delay",))
        text_id(b["id"])
        require(b["mode"] in ("DD","UD","GT"),"INVALID_REQUEST","DFCS mode")
        delay=b.get("delay",0)
        require(type(delay) is int and 0<=delay<=3600 and (b["mode"]=="GT" or delay==0),"INVALID_REQUEST","DFCS delay")
        exact(b["request"],("action","body"))
        # First managed scheduler supports read-only intents. No queued mutation
        # or RDS reservation (ACK is a separate state machine).
        require(b["request"]["action"]=="instance.query","UNSUPPORTED_OPERATION","Managed DFCS query only")
        require(type(b["request"]["body"]) is dict and "rds_session" not in b["request"]["body"],"INVALID_REQUEST","DFCS cannot queue RDS reservation")
    elif action=="instance.dfcs.run":exact(b,("id",));text_id(b["id"])
    else:
        exact(b,("id","receipt"));text_id(b["id"]);revision(b["receipt"])
    return 8
