"""Owner-signed opt-in managed store provisioning and resource policy.
The existing managed engine is reused, without exposing fixture setup APIs.
"""
import json,secrets,hashlib,datetime as dt
from contextlib import contextmanager
from common import require,Fault
from security_wire import canonical,mask
from linker.managed_owner_wire import body,grant_rows
from linker.b_policy_wire import hex_value
from .security import schema,environment
from . import trlog_store
def load(c):
    row=c.execute("SELECT val FROM policy WHERE key='active'").fetchone()
    require(row,"NOT_INITIALIZED","MainCore policy missing");return json.loads(row[0])
def verify(pol,r,action):
    p=r["payload"];data=body(p,action)
    require("auth" not in r and "delegation" not in r,"ACCESS_DENIED","Agent credentials cannot administer managed storage")
    require(pol.get("b_owner_public_key"),"FEATURE_DISABLED","Configure separate owner public key at initialization")
    require(p["state_id"]==pol.get("b_state_id"),"ACCESS_DENIED","Owner state identity differs")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pol["b_owner_public_key"])).verify(bytes.fromhex(p["signature"]),canonical(data))
    except ImportError:raise Fault("CRYPTO_REQUIRED","Owner signature verification requires cryptography")
    except Exception:raise Fault("INVALID_SIGNATURE","Managed owner signature verification failed")
    require(p["expected_policy_version"]==pol["policy_version"],"POLICY_CHANGED","Refresh owner policy version")
    return p
def location(root,pol):
    return root/("abc-managed-"+hex_value(pol.get("managed_store_id"),32))
def audit(c,r,pol,action,**extra):
    trlog_store.append(c,[dict(timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),type="USER_OPERATION",plugin="B",
        task_id={"bootstrap":"B_T011","replace":"B_T012","inspect":"B_T013","inventory":"B_T014","adopt":"B_T015","gap":"B_T016"}[action],
        ec_id=r["operation"],phase="COMMIT" if action in ("bootstrap","replace","adopt","gap") else "READ",status="success",code="OK",
        account=pol["principal"],ip=None,request_id=r["request_id"],trace_id=r["trace_id"],**extra)])
def grant(pol,s,f,actor,cap):
    row=next((x for x in pol.get("managed_grants",[]) if (x["S"],x["F"],x["environment_id"])==(s,f,actor)),None)
    require(row,"ACCESS_DENIED","Owner has not enrolled this managed resource for the environment")
    n=mask(row["rwxd"])&cap
    require(n,"ACCESS_DENIED","Managed resource grant has no effective permission")
    return format(n,"04b"),int(row["can_create"] and bool(n&4))
def dispatch(c,r,root,authority_db):
    from .abc_beta import AuthorityStore
    from plugins.G import managed_owner as engine
    action=r["operation"].removeprefix("b.managed.")
    schema(c)
    if action in ("bootstrap","replace","inspect"):
        c.execute("BEGIN IMMEDIATE")
        live=load(c);p=verify(live,r,action)
        if action=="bootstrap":
            require(not live.get("abc_managed_enabled") and not live.get("abc_beta_enabled"),"ALREADY_INITIALIZED","Existing managed or beta state must be preserved")
            require(mask(p["max_rwxd"])&~(mask(live["max_rwxd"])|1)==0,"ACCESS_DENIED","Bootstrap may only add explicit D to the existing ceiling")
            sid=secrets.token_hex(16);new=dict(live,managed_store_id=sid,abc_managed_enabled=True,managed_grants=[],max_rwxd=p["max_rwxd"])
            # Fresh unreachable directory until authority transaction commits.
            path=location(root,new);path.mkdir(mode=0o700)
            import os
            fd=os.open(path/"authority.key",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as h:
                h.write(secrets.token_bytes(32));h.flush();os.fsync(h.fileno())
            AuthorityStore(path,(path/"authority.key").read_bytes())
            live=new
        else:
            require(live.get("abc_managed_enabled") is True,"FEATURE_DISABLED","Managed store not provisioned")
            if action=="inspect":
                return dict(enabled=True,policy_version=live["policy_version"],grants=live["managed_grants"],max_rwxd=live["max_rwxd"])
            rows=grant_rows(p["grants"])
            for row in rows:
                environment(c,row["environment_id"],live)
                require(mask(row["rwxd"])&~mask(live["max_rwxd"])==0,"ACCESS_DENIED","Grant exceeds owner ceiling")
            live["managed_grants"]=rows
        live["policy_version"]+=1
        c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(live),))
        c.execute("CREATE TABLE IF NOT EXISTS managed_owner_history(version INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL)")
        raw=canonical(dict(action=action,grants=live["managed_grants"],max_rwxd=live["max_rwxd"]))
        c.execute("INSERT INTO managed_owner_history VALUES(?,?,?)",(live["policy_version"],raw.decode("ascii"),hashlib.sha256(raw).hexdigest()))
        audit(c,r,live,action,policy_version=live["policy_version"],grant_count=len(live["managed_grants"]))
        return dict(enabled=True,policy_version=live["policy_version"],sessions_invalidated=True,grant_count=len(live["managed_grants"]))
    live=load(c);p=verify(live,r,action)
    require(live.get("abc_managed_enabled") is True,"FEATURE_DISABLED","Managed store not provisioned")
    path=location(root,live);require((path/"managed-unified-fixture.sqlite3").is_file() and (path/"authority.key").is_file(),"NOT_INITIALIZED","Managed storage unavailable")
    key=(path/"authority.key").read_bytes();require(len(key)==32,"INVALID_CONFIG","Managed authority key")
    store=AuthorityStore(path,key)
    @contextmanager
    def fence():
        cc=authority_db()
        try:
            with cc:
                cc.execute("BEGIN IMMEDIATE");current=load(cc);verify(current,r,action)
                require(current.get("managed_store_id")==live["managed_store_id"] and current.get("abc_managed_enabled") is True,"POLICY_CHANGED","Managed store changed")
                yield
        finally:cc.close()
    if action=="inventory":
        out=engine.inventory(store,p)
        with fence():pass
        return out
    # Lock order FG -> authority is the same as ABC. Local policy + audit
    # commit together. No second MainCore write is required for success.
    store.fence=fence
    return engine.mutate(store,p,r["trace_id"])
