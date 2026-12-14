"""Apply an immutable performance generation to an offline APM runtime.
No key or permission configuration is exposed via the performance CLI.
"""
import sqlite3,threading
from contextlib import contextmanager
from common import require
from plugins.G.managed_apm import APMStore
from .abc_perf_profile import Profiles,validate,MiB
from .abc_pool_fixture import Pool
from .abc_fast_channel import FastChannel
class RolePools:
    supports_compact=True
    supports_apm=True
    def __init__(self,values):
        v=validate(values)
        self.pools={r:Pool(v[r+".workers"],v[r+".backlog"],v[r+".timeout_ms"]/1000) for r in ("A","B","C")}
    def __call__(self,target,op,payload,trace=None):
        require(target in self.pools,"UNSUPPORTED_OPERATION","Unknown role")
        return self.pools[target](target,op,payload,trace)
    def metrics(self):
        return {r:p.metrics() for r,p in self.pools.items()}
    def close(self):
        for p in self.pools.values():p.close()
class TunedAPM(APMStore):
    def __init__(self,root,key,values):
        v=validate(values)
        self._origin_cache_entries=v["B.origin_cache_entries"]
        self._node_cache_entries=v["FG.node_cache_entries"]
        self._node_cache_budget=v["FG.node_cache_budget_mib"]*MiB
        self._sqlite_cache_kib=v["G.sqlite_cache_kib"]
        self._lock_wait=v["G.lock_wait_ms"]/1000
        super().__init__(root,key)
    @contextmanager
    def db(self,write=False):
        c=sqlite3.connect(self.path,timeout=self._lock_wait,isolation_level=None)
        try:
            # These are invariant, not selectable performance flags.
            c.execute("PRAGMA synchronous=FULL")
            c.execute("PRAGMA cache_size=-"+str(self._sqlite_cache_kib))
            if write:c.execute("BEGIN IMMEDIATE")
            yield c
            if write:c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:c.execute("ROLLBACK")
            raise
        finally:c.close()
class Runtime:
    def __init__(self,state_dir,key,clock=None):
        self.profiles=Profiles(state_dir);self.root=state_dir;self.key=key;self.clock=clock
        self.lock=threading.RLock();self.closed=False
        self.snapshot=self.profiles.show()
        self.store,self.pool,self.channel=self._build(self.snapshot)
    def _build(self,snapshot):
        v=validate(snapshot["values"]);store=TunedAPM(self.root,self.key,v);pool=RolePools(v)
        try:
            ch=FastChannel(store,pool=pool,parallel=v["PSC.parallel"],capacity=v["PSC.capacity"],per_key=v["PSC.per_key"],
                           cache=v["PSC.plan_cache"],clock=self.clock,byte_budget=v["PSC.request_budget_mib"]*MiB,
                           cache_entries=v["PSC.cache_entries"],cache_budget=v["PSC.cache_budget_mib"]*MiB,
                           queue_wait=v["PSC.queue_wait_ms"]/1000,compact=v["C.compact"],cache_nodes=v["FG.node_cache"])
            return store,pool,ch
        except BaseException:pool.close();raise
    def submit(self,*a,**kw):
        with self.lock:
            require(not self.closed,"LINKER_UNAVAILABLE","Runtime closed")
            return self.channel.submit(*a,**kw)
    def refresh(self):
        with self.lock:
            require(not self.closed,"LINKER_UNAVAILABLE","Runtime closed")
            s=self.profiles.show()
            if s["generation"]==self.snapshot["generation"]:return s["generation"]
            require(self.channel.lanes.metrics()["outstanding"]==0,"BUSY","Drain current generation first")
            # Construct replacement without changing the active generation on failure.
            store,pool,ch=self._build(s)
            self.channel.close();self.pool.close()
            self.store,self.pool,self.channel=store,pool,ch
            self.snapshot=s
            return s["generation"]
    def metrics(self):
        with self.lock:return dict(active_generation=self.snapshot["generation"],configured_generation=self.profiles.show()["generation"],**self.channel.metrics())
    def close(self):
        with self.lock:
            if self.closed:return
            self.closed=True;self.channel.close();self.pool.close()
    def __enter__(self):return self
    def __exit__(self,*a):self.close()
