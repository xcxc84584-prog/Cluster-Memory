"""Sixth integration: snapshot READ, geometry cache, cooperative pipeline."""
import time,threading,hashlib
from common import require
from linker.abc_wire import decode,text_id
from linker.managed_wire import digest,MAX_BLOB
from plugins.G.managed_snapshot_read import SnapshotRead
from plugins.G.managed_apm import APMStore
from plugins.F.managed_tree import Tree
from plugins.B.tasks.B_T006 import evaluate
from .abc_fast_channel import PlanCache,packed,resource
from .abc_lane_fixture import Sequencer
from .abc_global_gate import Gate
from .abc_apm_fixture import run
from .abc_pool_fixture import Pool
from .abc_perf_runtime import Runtime,TunedAPM,RolePools
from .abc_perf_profile import validate,MiB
class SnapshotStore(SnapshotRead,APMStore):pass
class SnapshotTuned(SnapshotRead,TunedAPM):pass
class GeometryCache(PlanCache):
    def dispatch(self,pool,scope,target,op,payload):
        if target!="C" or op not in ("compact.plan","read.plan") or payload.get("command",{}).get("operation")!="READ":
            return super().dispatch(pool,scope,target,op,payload)
        # The normalized command has already passed A. Only operation identity
        # is removed; all geometry and snapshot/policy fields remain bound.
        c=payload["command"];canonical=dict(payload,command=dict(c,operation_id="geometry-template"))
        raw=packed(canonical)
        key=hashlib.sha256(packed([scope,target,op,"geometry/1"])+b"\0"+raw).digest()
        with self.lock:
            b=self.items.get(key)
            if b is not None:self.hits+=1;self.items.move_to_end(key)
            else:self.misses+=1
        if b is None:
            obj=pool(target,op,canonical)
            require(obj["plan"]["command_digest"]==digest(canonical["command"]),"HASH_MISMATCH","Geometry template binding")
            b=packed(obj);cost=len(b)+256
            if len(raw)<=65536 and cost<=min(self.budget,65536):
                with self.lock:
                    old=self.items.pop(key,None)
                    if old is not None:self.bytes-=len(old)+256
                    while self.items and (len(self.items)>=self.entries or self.bytes+cost>self.budget):
                        _,old=self.items.popitem(last=False);self.bytes-=len(old)+256;self.evictions+=1
                    self.items[key]=b;self.bytes+=cost
        out=decode(b);out["plan"]["command_digest"]=digest(c);return out
class Pipeline:
    def __init__(self,store,root,pool=None,parallel=4,capacity=32,per_key=8,cache=True,clock=None,*,byte_budget=64<<20,cache_entries=256,cache_budget=2<<20,queue_wait=10,compact=True,cache_nodes=True):
        require(0<queue_wait<=30 and 1<=per_key<=capacity,"INVALID_CONFIG","Pipeline limits")
        self.store=store;self.pool=pool if pool is not None else Pool(2,8);self.own_pool=pool is None
        self.cache=GeometryCache(cache_entries,cache_budget) if cache else None
        self.gate=Gate(root,keep_open=True);self.lanes=Sequencer(parallel,capacity,capacity,byte_budget)
        self.clock=clock if clock is not None else lambda:int(time.time())
        self.queue_wait=queue_wait;self.compact=compact;self.cache_nodes=cache_nodes;self.per_key=per_key
        self.lock=threading.RLock();self.counts={};self.closed=False
    def submit(self,actor,session,raw,token,data=b"",source=None,stage_id=None,final_token=None,queue_ttl=None):
        text_id(actor);text_id(session);require(type(data) is bytes and len(data)<=MAX_BLOB,"RESOURCE_LIMIT","Payload budget")
        ttl=self.queue_wait if queue_ttl is None else min(queue_ttl,self.queue_wait)
        wire=packed(dict(raw=raw,token=token,source=source,stage_id=stage_id,final_token=final_token));f=decode(wire);r=f["raw"]
        key=resource(r);scope=(actor,session,*key);mode="R" if r.get("operation")=="READ" else "W"
        if mode=="R":require(data==b"" and source is None and stage_id is None and final_token is None,"INVALID_REQUEST","READ payload or stage")
        weight=len(wire)*2+len(data)+512+(MAX_BLOB if mode=="R" else 0)
        with self.lock:
            require(not self.closed,"LINKER_UNAVAILABLE","Pipeline closed")
            require(self.counts.get(key,0)<self.per_key,"RESOURCE_LIMIT","Local resource budget")
            id=self.gate.reserve(key,mode,weight,ttl,principal=actor);self.counts[key]=self.counts.get(key,0)+1
            def dispatch(t,o,p):
                return self.cache.dispatch(self.pool,scope,t,o,p) if self.cache else self.pool(t,o,p)
            started=threading.Event()
            def job():
                started.set()
                try:
                    # A pure preflight can overlap another request's gated work.
                    normalized=dispatch("A","command.normalize",r)
                    self.gate.wait(id)
                    def d(t,o,p):return normalized if t=="A" and o=="command.normalize" and p==r else dispatch(t,o,p)
                    d.supports_compact=True;d.supports_apm=True
                    if mode=="R":
                        def policy(rows,length,start,end,required,ceiling,actor,creator):
                            return d("B","apm.evaluate",dict(rows=rows,length=length,start=start,end=end,required=required,ceiling=ceiling,actor=actor,creator=creator))["decision"]
                        return self.store.snapshot_read(actor,session,r,f["token"],self.clock,lambda x:d("A","command.normalize",x)["command"],lambda x:d("C","read.plan",x)["plan"],(lambda x:d("C","compact.plan",x)["plan"]) if self.compact else None,Tree,policy,self.cache_nodes)
                    return run(self.store,actor,session,r,f["token"],data,f["source"],self.clock(),dispatch=d,stage_id=f["stage_id"],final_token=f["final_token"],compact=self.compact,cache_nodes=self.cache_nodes,clock=self.clock)
                finally:self.gate.release(id)
            try:future=self.lanes.submit(id,job,weight,ttl)
            except BaseException:
                self.gate.release(id);self.counts[key]-=1
                if not self.counts[key]:del self.counts[key]
                raise
            def done(_):
                try:
                    if not started.is_set():self.gate.release(id,queued_only=True)
                finally:
                    with self.lock:
                        self.counts[key]-=1
                        if not self.counts[key]:del self.counts[key]
            future.add_done_callback(done);return future
    def metrics(self):return dict(lanes=self.lanes.metrics(),cache=self.cache.metrics() if self.cache else None,pool=self.pool.metrics(),gate=self.gate.metrics())
    def close(self):
        with self.lock:self.closed=True
        self.lanes.close();self.gate.close()
        if self.own_pool:self.pool.close()
    def __enter__(self):return self
    def __exit__(self,*a):self.close()
class PipelineRuntime(Runtime):
    def _build(self,snapshot):
        v=validate(snapshot["values"]);store=SnapshotTuned(self.root,self.key,v);pool=RolePools(v)
        try:
            ch=Pipeline(store,self.root,pool,parallel=v["PSC.parallel"],capacity=v["PSC.capacity"],per_key=v["PSC.per_key"],cache=v["PSC.plan_cache"],clock=self.clock,byte_budget=v["PSC.request_budget_mib"]*MiB,cache_entries=v["PSC.cache_entries"],cache_budget=v["PSC.cache_budget_mib"]*MiB,queue_wait=v["PSC.queue_wait_ms"]/1000,compact=v["C.compact"],cache_nodes=v["FG.node_cache"])
            return store,pool,ch
        except BaseException:pool.close();raise
