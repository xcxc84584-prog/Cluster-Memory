"""Fourth integration: ordered resource lanes and bounded pure READ-plan cache.
Trusted offline fixture. Never cache authorization, receipt, token or payload.
"""
import hashlib,json,threading,time
from collections import OrderedDict
from common import require
from linker.abc_wire import decode,MAX_FRAME,text_id
from linker.managed_wire import MAX_BLOB
from .abc_lane_fixture import Sequencer
from .abc_pool_fixture import Pool
from .abc_apm_fixture import run
def packed(o):
    b=json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    require(len(b)<=MAX_FRAME,"RESOURCE_LIMIT","Control frame budget")
    return b
class PlanCache:
    def __init__(self,entries=256,budget=2<<20):
        require(type(entries) is int and 1<=entries<=1024 and type(budget) is int and 65536<=budget<=8<<20,"INVALID_CONFIG","Cache budget")
        self.entries=entries;self.budget=budget;self.bytes=0;self.items=OrderedDict();self.lock=threading.Lock()
        self.hits=0;self.misses=0;self.evictions=0
    def dispatch(self,pool,scope,target,op,payload):
        eligible=(target=="A" and op=="command.normalize" and payload.get("operation")=="READ") or (target=="C" and op=="compact.plan" and payload.get("command",{}).get("operation")=="READ")
        if not eligible:return pool(target,op,payload)
        raw=packed(payload)
        # Scope includes actor, session and resource; complete input binds command,
        # anchor/current revision, root and P. Cache is local to one channel/pool.
        key=hashlib.sha256(packed([scope,target,op])+b"\0"+raw).digest()
        with self.lock:
            b=self.items.get(key)
            if b is not None:
                self.hits+=1;self.items.move_to_end(key);return decode(b)
            self.misses+=1
        out=pool(target,op,payload);b=packed(out)
        cost=len(b)+256
        if len(raw)<=65536 and cost<=min(self.budget,65536):
            with self.lock:
                old=self.items.pop(key,None)
                if old is not None:self.bytes-=len(old)+256
                while self.items and (len(self.items)>=self.entries or self.bytes+cost>self.budget):
                    _,old=self.items.popitem(last=False);self.bytes-=len(old)+256;self.evictions+=1
                self.items[key]=b;self.bytes+=cost
        return out
    def metrics(self):
        with self.lock:return dict(hits=self.hits,misses=self.misses,evictions=self.evictions,entries=len(self.items),estimated_bytes=self.bytes)
class ScopedDispatch:
    supports_compact=True
    supports_apm=True
    def __init__(self,pool,cache,scope):
        self.pool=pool;self.cache=cache;self.scope=scope
    def __call__(self,target,op,payload):
        return self.cache.dispatch(self.pool,self.scope,target,op,payload)
def resource(raw):
    require(type(raw) is dict and type(raw.get("target")) is dict,"INVALID_REQUEST","Lane target")
    t=raw["target"]
    if t.get("kind")=="filename":return text_id(t.get("storage")),text_id(t.get("name"))
    if t.get("kind")=="coordinate_range":
        a,b=t.get("start"),t.get("end")
        require(type(a) is dict and type(b) is dict and all(a.get(k)==b.get(k) for k in ("S","F","V")),"INVALID_REQUEST","Lane range identity")
        return text_id(a.get("S")),text_id(a.get("F"))
    require(False,"UNSUPPORTED_TARGET","Lane target")
class FastChannel:
    def __init__(self,store,pool=None,parallel=4,capacity=32,per_key=8,cache=True,clock=None,*,byte_budget=64<<20,cache_entries=256,cache_budget=2<<20,queue_wait=10,compact=True,cache_nodes=True):
        self.store=store;self.own_pool=pool is None;self.pool=pool if pool is not None else Pool(workers=2,backlog=8)
        require(0<queue_wait<=30,"INVALID_CONFIG","Queue wait")
        self.queue_wait=queue_wait;self.compact=compact;self.cache_nodes=cache_nodes
        self.lanes=Sequencer(parallel,capacity,per_key,byte_budget);self.cache=PlanCache(cache_entries,cache_budget) if cache else None
        self.clock=clock if clock is not None else lambda:int(time.time())
    def submit(self,actor,session,raw,token,data=b"",source=None,stage_id=None,final_token=None,queue_ttl=None):
        queue_ttl=self.queue_wait if queue_ttl is None else min(queue_ttl,self.queue_wait)
        text_id(actor);text_id(session)
        require(type(data) is bytes and len(data)<=MAX_BLOB,"RESOURCE_LIMIT","Payload budget")
        # Snapshot request and credentials at admission, not mutable references.
        wire=packed(dict(raw=raw,token=token,source=source,stage_id=stage_id,final_token=final_token))
        frozen=decode(wire);key=resource(frozen["raw"])
        dispatch=ScopedDispatch(self.pool,self.cache,(actor,session,*key)) if self.cache is not None else self.pool
        def job():
            # Sample time at dequeue, so waiting does not extend a permit's TTL.
            return run(self.store,actor,session,frozen["raw"],frozen["token"],data,frozen["source"],self.clock(),dispatch=dispatch,stage_id=frozen["stage_id"],final_token=frozen["final_token"],compact=self.compact,cache_nodes=self.cache_nodes,clock=self.clock)
        return self.lanes.submit(key,job,weight=len(wire)*2+len(data)+512,queue_ttl=queue_ttl)
    def metrics(self):
        return dict(lanes=self.lanes.metrics(),cache=self.cache.metrics() if self.cache else None,pool=self.pool.metrics())
    def close(self):
        self.lanes.close()
        if self.own_pool:self.pool.close()
    def __enter__(self):return self
    def __exit__(self,*a):self.close()
