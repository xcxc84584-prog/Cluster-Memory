"""Bounded transaction-local node cache for trusted APM fixture ports.
No cache survives a transaction. Return detached objects, never mutable cache aliases.
"""
from collections import OrderedDict
from copy import deepcopy
from .managed_nodes import Port
from common import require
class CachedPort(Port):
    def __init__(self,c,entries=512,budget=2<<20,readonly=False):
        require(type(entries) is int and 1<=entries<=2048 and type(budget) is int and 65536<=budget<=8<<20,"INVALID_CONFIG","Node cache bounds")
        super().__init__(c,readonly=readonly);self.entries=entries;self.budget=budget
        self.cache=OrderedDict();self.cache_bytes=0;self.hits=0;self.misses=0
    def get(self,key):
        if key in self.cache:
            self.hits+=1;self.cache.move_to_end(key)
            return deepcopy(self.cache[key][0])
        self.misses+=1;obj=super().get(key)
        # Conservative bounded estimate for canonical ASCII JSON plus Python object overhead.
        import json
        cost=8*len(json.dumps(obj,ensure_ascii=True))+1024
        if cost<=self.budget:
            while self.cache and (len(self.cache)>=self.entries or self.cache_bytes+cost>self.budget):
                _,(_,n)=self.cache.popitem(last=False);self.cache_bytes-=n
            self.cache[key]=(deepcopy(obj),cost);self.cache_bytes+=cost
        return obj
