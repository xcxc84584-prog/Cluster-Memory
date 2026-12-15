"""MainCore authority-owned global route ceiling and signed owner UI policy CAS.
Includes opt-in external read overlay, not an approval issuer or OS sandbox.
"""
import datetime as dt,json,secrets,hashlib
from common import require,Fault
from security_wire import canonical,mask
from linker.b_policy_wire import hex_value,permission,rules,segments,signed_body
from linker.error_contract import envelope
from . import trlog_store
from linker.external_policy_wire import delete_ceiling
def init(public_key):
    if public_key is None:return {}
    hex_value(public_key,64)
    return dict(b_owner_public_key=public_key,b_state_id=secrets.token_hex(16),b_route_rules=[],b_segment_rules=[])
def descriptor(pol):
    key=pol.get("b_owner_public_key")
    return dict(enabled=bool(key),state_id=pol.get("b_state_id"),
        owner_key_fingerprint=hashlib.sha256(bytes.fromhex(key)).hexdigest() if key else None,
        policy_version=pol["policy_version"],managed_storage_enabled=pol.get("abc_managed_enabled") is True,scope="global-route-ceiling",managed_segment_rules=True,approval_supported=False,external_policy_enabled="b_external_rules" in pol,external_write_supported=True,external_agent_supported=True,external_delete_available=delete_ceiling(pol),external_read_approval_supported=True)
def fault(code,msg,r,field):
    d=envelope(code,r);d["location"].update(component="B",operation="policy.evaluate",task="B_T007",phase="VU",field=field,precision="field")
    return Fault(code,msg,d)
def effective(pol,target,op,cap,need,r):
    if not pol.get("b_owner_public_key"):return cap
    matching=[x for x in pol.get("b_route_rules",[]) if x["target"] in (target,"*") and x["operation"] in (op,"*")]
    auto=available=cap
    for x in matching:
        a,h=permission(x["permission"]);auto&=a;available&=a|h
    if need&available!=need:raise fault("ACCESS_DENIED","Owner route policy denies required permission",r,"permission")
    if need&auto!=need:raise fault("APPROVAL_REQUIRED","Owner route requires explicit approval; no approval workflow is connected",r,"permission")
    return auto
def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS b_route_receipt(
        sid TEXT NOT NULL,rid TEXT NOT NULL,trace TEXT NOT NULL,target TEXT NOT NULL,op TEXT NOT NULL,
        allowed INTEGER NOT NULL,version INTEGER NOT NULL,PRIMARY KEY(sid,rid))""")
def receipt(c,pol,sid,rid,trace,target,op,allowed):
    if not pol.get("b_owner_public_key"):return
    schema(c)
    c.execute("INSERT INTO b_route_receipt VALUES(?,?,?,?,?,?,?)",(sid,rid,trace,target,op,allowed,pol["policy_version"]))
    c.execute("DELETE FROM b_route_receipt WHERE sid IN (SELECT sid FROM sessions WHERE expires<=strftime('%s','now'))")
def checkpoint(c,pol,sid,rid,trace,op,need,r):
    if not pol.get("b_owner_public_key"):return
    schema(c);q=c.execute("SELECT trace,op,allowed,version FROM b_route_receipt WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    if not(q and q[0]==trace and q[1]==op and q[3]==pol["policy_version"] and need&q[2]==need):
        raise fault("ACCESS_DENIED","Owner route receipt does not authorize this checkpoint",r,"permission")
def owner(c,r,pol):
    op=r["operation"];p=r["payload"]
    if op=="b.ui.descriptor":
        require(not p,"INVALID_REQUEST","Descriptor takes no parameters");return descriptor(pol)
    action={"b.ui.inspect":"inspect","b.ui.replace":"replace"}.get(op)
    require(action,"UNSUPPORTED_OPERATION","Unknown owner policy action")
    require("auth" not in r and "delegation" not in r,"ACCESS_DENIED","Agent credentials are not owner UI credentials")
    body=signed_body(p,action)
    c.execute("BEGIN IMMEDIATE")
    live=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
    require(live.get("b_owner_public_key"),"FEATURE_DISABLED","Owner UI public key not configured")
    require(p["state_id"]==live.get("b_state_id"),"ACCESS_DENIED","Owner policy state identity mismatch")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(live["b_owner_public_key"])).verify(bytes.fromhex(p["signature"]),canonical(body))
    except ImportError:raise Fault("CRYPTO_REQUIRED","Owner signature verification requires cryptography")
    except Exception:raise Fault("INVALID_SIGNATURE","Owner policy signature verification failed")
    require(p["expected_policy_version"]==live["policy_version"],"POLICY_CHANGED","Owner policy version differs; refresh the UI")
    if action=="inspect":return dict(descriptor(live),rules=live.get("b_route_rules",[]),segments=live.get("b_segment_rules",[]),external_rules=live.get("b_external_rules"))
    new=rules(p["rules"]);new_segments=segments(p["segments"]) if "segments" in p else live.get("b_segment_rules",[]);before=live["policy_version"]
    from .b_external_policy import canonical_rules
    external=canonical_rules(p["external_rules"],live["roots"],live.get("b_external_rules",[])) if "external_rules" in p else live.get("b_external_rules")
    require(before<2**53-2,"VERSION_OVERFLOW","Policy generation exhausted")
    # Preserve observed policy generations in the same authority transaction.
    c.execute("""CREATE TABLE IF NOT EXISTS b_policy_history(
        version INTEGER PRIMARY KEY,changed_at TEXT NOT NULL,rule_body TEXT NOT NULL,digest TEXT NOT NULL,
        trace_id TEXT NOT NULL,kind TEXT NOT NULL)""")
    stamp=dt.datetime.now(dt.timezone.utc).isoformat()
    prior=canonical(dict(rules=live.get("b_route_rules",[]),segments=live.get("b_segment_rules",[]),external_rules=live.get("b_external_rules")))
    c.execute("INSERT OR IGNORE INTO b_policy_history VALUES(?,?,?,?,?,?)",
        (before,stamp,prior.decode("ascii"),hashlib.sha256(prior).hexdigest(),r["trace_id"],"OBSERVED_BASELINE"))
    raw=canonical(dict(rules=new,segments=new_segments,external_rules=external))
    c.execute("INSERT INTO b_policy_history VALUES(?,?,?,?,?,?)",
        (before+1,stamp,raw.decode("ascii"),hashlib.sha256(raw).hexdigest(),r["trace_id"],"OWNER_REPLACE"))
    live.update(b_route_rules=new,b_segment_rules=new_segments,policy_version=before+1)
    if external is not None:live["b_external_rules"]=external
    c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(live),))
    trlog_store.append(c,[dict(timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),type="USER_OPERATION",
        plugin="B",task_id="B_T008",ec_id="b.ui.replace",phase="COMMIT",status="success",code="OK",
        account=live["principal"],ip=None,request_id=r["request_id"],trace_id=r["trace_id"],
        previous_policy_version=before,policy_version=before+1,rule_count=len(new),segment_count=len(new_segments),external_rule_count=len(external or []))])
    return dict(descriptor(live),rules=new,segments=new_segments,external_rules=external,sessions_invalidated=True)
