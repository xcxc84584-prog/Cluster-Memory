"""Resource policy generation fixture. Immutable versions retain publication P.
Current resource view overlays head P, with its own recomputed digest.
No real MainCore or UI management route.
"""
import json
from common import require
from linker.abc_wire import text_id,revision,exact
from linker.managed_wire import digest
from .managed_read_guard import ReadGuard
class EpochGuard(ReadGuard):
    def _get(self,c,s,f,v=None):
        if v is not None:return super()._get(c,s,f,v)
        h=c.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(s,f)).fetchone()
        if h is None:return None
        m=super()._get(c,s,f,h[0])
        require(m["I"]==h[1] and m["P"]<=h[2],"HASH_MISMATCH","Head state mismatch")
        m=dict(m,P=h[2]);m["digest"]=digest({k:x for k,x in m.items() if k!="digest"})
        return m
    def inspect(self,s,f,v=None):
        text_id(s);text_id(f)
        if v is not None:revision(v)
        with self.db() as c:
            c.execute("BEGIN");return self._get(c,s,f,v)
    def fixture_set_policy(self,s,f,principal,session,metadata,policy):
        for x in (s,f,principal,session):text_id(x)
        require(type(metadata) is bool,"INVALID_REQUEST","Metadata permission")
        exact(policy,("general","ceiling","rules","gaps"))
        with self.db(True) as c:
            h=c.execute("SELECT p FROM head WHERE s=? AND f=?",(s,f)).fetchone()
            require(h is not None,"MAPPING_UNAVAILABLE","Resource missing")
            require(h[0]<2**53-1,"VERSION_OVERFLOW","Policy generation exhausted")
            epoch=h[0]+1;body=dict(metadata=metadata,policy=dict(policy,epoch=epoch))
            c.execute("INSERT INTO fixture_policy VALUES(?,?,?,?,?) ON CONFLICT(s,f,principal,session) DO UPDATE SET body=excluded.body",(s,f,principal,session,json.dumps(body,sort_keys=True)))
            c.execute("UPDATE head SET p=? WHERE s=? AND f=?",(epoch,s,f))
            return epoch
