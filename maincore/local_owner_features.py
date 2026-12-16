"""Explicit trusted-local desktop opt-in, no automatic Agent authorization."""
import json, datetime as dt
from common import require
from plugins.OwnerBroker.native_consent import confirm
from . import trlog_store

FEATURES=("diagnostic","locator_enabled","external_lists_enabled","index_management_enabled")

def execute(c,r,pol):
    p=r["payload"]
    require(not p and "auth" not in r and "delegation" not in r,"INVALID_REQUEST","Native Owner request takes no parameters or Agent credentials")
    require(not pol.get("b_owner_public_key"),"ACCESS_DENIED","Signed Owner policy cannot be changed by native consent")
    previous=pol["policy_version"]
    if all(pol.get(name) is True for name in FEATURES):
        return dict(policy_version=previous,changed=False,features=list(FEATURES))
    confirm("Cluster Memory — Owner retrieval setup",
            "Enable local diagnostic reads, C coordinate locator, external List inspection, and private Tag/Grammar index management. "
            "This does not grant any Agent additional RWXD rights or authorize new source paths. "
            "Existing sessions become stale; explicitly reopen the same authorized mask and restart the UI.")
    c.execute("BEGIN IMMEDIATE")
    live=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
    require(live["policy_version"]==previous and not live.get("b_owner_public_key"),"POLICY_CHANGED","Policy changed during Owner review")
    require(previous<2**53-2,"VERSION_OVERFLOW","Policy generation exhausted")
    live.update({name:True for name in FEATURES})
    live["policy_version"]=previous+1
    c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(live),))
    trlog_store.append(c,[dict(timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),
        type="USER_OPERATION",plugin="MainCore",ec_id="owner.retrieval.enable",phase="COMMIT",
        status="success",code="OK",account=live["principal"],ip=None,request_id=r["request_id"],
        trace_id=r["trace_id"],previous_policy_version=previous,policy_version=previous+1)])
    return dict(policy_version=previous+1,changed=True,features=list(FEATURES),sessions_invalidated=True)
