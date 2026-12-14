"""Trusted internal owner binding EC. Existing resources only; no grants.
No Agent CLI/MCP or public MainCore dispatch. FG -> MainCore lock order.
"""
import json,time
from contextlib import closing
from common import require
from linker.de_owner_binding_wire import DOMAIN,validate
from linker.managed_wire import digest,number
from .apm_owner import _verify
from .security import environment
from .de_managed_binding import schema,target_schema,binding,reserved

MAX_RECEIPTS=4096

def CP(body,signature):validate(body,signature)
def VU(body,signature,authority,clock):
    CP(body,signature);_verify(body,signature,authority,clock,DOMAIN)
def TrLog(c,body):
    c.execute("INSERT INTO logs(ts,event,body) VALUES(?,?,?)",
              (str(time.time()),"VU_NORMAL",json.dumps(dict(task="DE_OWNER_BINDING",action=body["action"],digest=digest(body),status="COMMITTED"))))
def AE(store,authority_db,body,signature,clock):
    s,f=body["S"],body["F"]
    with store.db(True) as fg:
        authority=fg.execute("SELECT deployment,epoch,pubkey,active FROM apm_owner_authority WHERE slot=1").fetchone()
        VU(body,signature,authority,clock)
        current=store._get(fg,s,f)
        require(current is not None and (current["V"],current["I"],current["P"])==
                (body["V"],number(body["I"]),number(body["P"])),"VERSION_CONFLICT","Owner resource changed")
        with closing(authority_db()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("SELECT val FROM policy WHERE key='active'").fetchone()
            require(row is not None,"POLICY_CHANGED","Missing owner policy")
            pol=json.loads(row[0])
            require(pol.get("de_owner_binding_enabled") is True and pol.get("de_beta_enabled") is True and
                    pol.get("de_managed_only") is True and pol.get("abc_beta_enabled") is True,
                    "FEATURE_DISABLED","Owner binding disabled")
            version=number(body["policy_version"])
            require(pol["policy_version"]==version,"POLICY_CHANGED","Owner policy changed")
            eid,tecc,plugin,scope=(body[k] for k in ("eid","tecc","plugin","scope"))
            env=environment(c,eid,pol)
            require(env[1]==tecc,"ACCESS_DENIED","Owner TECC mismatch")
            grant=c.execute("SELECT policy_version FROM de_metadata_grant WHERE eid=? AND tecc=? AND plugin=? AND scope=?",(eid,tecc,plugin,scope)).fetchone()
            require(grant==(version,),"ACCESS_DENIED","Existing scope grant required")
            schema(c);target_schema(c)
            c.execute("CREATE TABLE IF NOT EXISTS de_owner_binding_receipt(nonce TEXT PRIMARY KEY,digest TEXT NOT NULL,expires INTEGER NOT NULL)")
            c.execute("DELETE FROM de_owner_binding_receipt WHERE expires<=?",(clock(),))
            require(not c.execute("SELECT 1 FROM de_owner_binding_receipt WHERE nonce=?",(body["nonce"],)).fetchone(),"REPLAY","Owner binding consumed")
            require(c.execute("SELECT count(*) FROM de_owner_binding_receipt").fetchone()[0]<MAX_RECEIPTS,"RESOURCE_LIMIT","Owner binding receipt capacity")
            if body["action"]=="bind_metadata":
                require(0<current["size"]<=1<<20,"RESOURCE_LIMIT","Metadata document size")
                require(binding(c,eid,tecc,plugin,scope) is None and not reserved(c,s,f),"BINDING_CONFLICT","Metadata resource already bound or reserved")
                require(not c.execute("SELECT 1 FROM de_instance_target WHERE s=? AND f=?",(s,f)).fetchone(),"BINDING_CONFLICT","Source cannot become metadata")
                c.execute("INSERT INTO de_managed_binding VALUES(?,?,?,?,?,?,?)",(eid,tecc,plugin,scope,version,s,f))
            else:
                b=binding(c,eid,tecc,plugin,scope)
                require(b is not None and b[0]==version,"NOT_INITIALIZED","Metadata binding required")
                require(not reserved(c,s,f),"ACCESS_DENIED","Reserved metadata cannot be a source")
                require(not c.execute("SELECT 1 FROM de_instance_target WHERE eid=? AND tecc=? AND plugin=? AND scope=? AND s=? AND f=?",(eid,tecc,plugin,scope,s,f)).fetchone(),"BINDING_CONFLICT","Source already registered")
                c.execute("INSERT INTO de_instance_target VALUES(?,?,?,?,?,?,?)",(eid,tecc,plugin,scope,version,s,f))
            c.execute("INSERT INTO de_owner_binding_receipt VALUES(?,?,?)",(body["nonce"],digest(body),body["expires"]))
            VU(body,signature,authority,clock)
            TrLog(c,body)
    return dict(status="COMMITTED",action=body["action"],plugin=body["plugin"],scope=body["scope"])
def execute(store,authority_db,body,signature,*,clock=time.time):
    CP(body,signature)
    return AE(store,authority_db,dict(body),signature,clock)
