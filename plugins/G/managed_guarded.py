"""G offline guarded commit adapter. Only trusted fixture code may call this.
Policy administration is a test setup function, not UI/CLI/MCP.
"""
import json
from common import require
from linker.abc_wire import text_id,exact
from linker.managed_wire import digest,number
from linker.abc_permit_fixture import verify
from .managed_unified import Unified
from .managed_nodes import Port
class Guarded(Unified):
    def __init__(self,root,key):
        super().__init__(root)
        require(type(key) is bytes and len(key)>=32,"INVALID_REQUEST","Fixture key")
        self._fixture_key=key
        with self.db(True) as c:
            c.execute("CREATE TABLE IF NOT EXISTS fixture_policy(s TEXT,f TEXT,principal TEXT,session TEXT,body TEXT NOT NULL,PRIMARY KEY(s,f,principal,session))")
            c.execute("CREATE TABLE IF NOT EXISTS fixture_nonce(nonce TEXT PRIMARY KEY,op TEXT NOT NULL)")
    def _policy(self,c,s,f,principal,session):
        r=c.execute("SELECT body FROM fixture_policy WHERE s=? AND f=? AND principal=? AND session=?",(s,f,principal,session)).fetchone()
        require(r is not None,"ACCESS_DENIED","Fixture identity or resource unavailable")
        return json.loads(r[0])
    def fixture_set_policy(self,s,f,principal,session,metadata,policy):
        for x in (s,f,principal,session):text_id(x)
        require(type(metadata) is bool,"INVALID_REQUEST","Metadata permission")
        exact(policy,("general","ceiling","rules","gaps"))
        with self.db(True) as c:
            row=c.execute("SELECT body FROM fixture_policy WHERE s=? AND f=? AND principal=? AND session=?",(s,f,principal,session)).fetchone()
            epoch=number(json.loads(row[0])["policy"]["epoch"])+1 if row else 1
            body=dict(metadata=metadata,policy=dict(policy,epoch=epoch))
            c.execute("INSERT INTO fixture_policy VALUES(?,?,?,?,?) ON CONFLICT(s,f,principal,session) DO UPDATE SET body=excluded.body",(s,f,principal,session,json.dumps(body,sort_keys=True)))
        return epoch
    def metadata(self,s,f,principal,session,anchor,resolver):
        with self.db() as c:
            c.execute("BEGIN");c.execute("PRAGMA query_only=ON")
            policy=self._policy(c,s,f,principal,session)
            require(policy["metadata"],"ACCESS_DENIED","Metadata not authorized")
            m=self._get(c,s,f);require(m is not None,"MAPPING_UNAVAILABLE","Resource unavailable")
            a=self._get(c,s,f,anchor)
            t=Port(c)
            return dict(policy=policy["policy"],anchor=a,current=m,
                        old_extents=resolver(t,a,0,a["size"]),current_extents=resolver(t,m,0,m["size"]))
    def guarded_commit(self,principal,session,plan,footprint,token,data,planner,clock=None,hook=None):
        for x in (principal,session):text_id(x)
        edit=plan["edit"];s,f,op=(edit[k] for k in ("S","F","operation_id"))
        def guard(c,phase):
            policy=self._policy(c,s,f,principal,session)
            require(policy["metadata"],"ACCESS_DENIED","Metadata revoked")
            q=policy["policy"]
            claims=dict(principal=principal,session=session,S=s,F=f,operation_id=op,
                        command_digest=plan["command_digest"],plan_digest=digest(plan),
                        footprint_digest=digest(footprint),edit_digest=digest(edit),
                        policy_digest=digest(q),epoch=q["epoch"])
            nonce=verify(self._fixture_key,token,claims,clock() if clock else None)
            require(c.execute("SELECT 1 FROM fixture_nonce WHERE nonce=?",(nonce,)).fetchone() is None,"REPLAY","Permit consumed")
            if phase=="enter":
                require(c.execute("SELECT 1 FROM receipts WHERE op=?",(op,)).fetchone() is None,"REPLAY","Query status instead of repeating commit")
            else:c.execute("INSERT INTO fixture_nonce VALUES(?,?)",(nonce,op))
        return super().edit(edit,data,planner,hook,guard)
