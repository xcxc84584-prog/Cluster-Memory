"""F immutable ordered map for fixture indexes; deterministic hash-priority treap.
Expected logarithmic paths; hard depth limit, not worst-case AVL guarantee.
"""
from common import require
from linker.managed_wire import digest
MAX_DEPTH=96
class Map:
    def __init__(self,port):self.port=port
    def node(self,r):
        n=self.port.get(r)
        require(n.get("kind")=="origin-map/1" and digest(n)==r,"HASH_MISMATCH","Map node")
        return n
    def put(self,k,v,l,r):
        n=dict(kind="origin-map/1",key=k,value=v,left=l,right=r,priority=digest(k))
        h=digest(n);self.port.put(h,n);return h
    def priority(self,n):return n["priority"],n["key"]
    def get(self,r,k):
        for _ in range(MAX_DEPTH):
            if r is None:return None
            n=self.node(r)
            if k==n["key"]:return n["value"]
            r=n["left"] if k<n["key"] else n["right"]
        require(False,"RESOURCE_LIMIT","Map depth")
    def floor(self,r,k):
        found=None
        for _ in range(MAX_DEPTH):
            if r is None:return found
            n=self.node(r)
            if k==n["key"]:return n["key"],n["value"]
            if k<n["key"]:r=n["left"]
            else:found=(n["key"],n["value"]);r=n["right"]
        require(False,"RESOURCE_LIMIT","Map depth")
    def set(self,r,k,v,depth=0):
        require(depth<MAX_DEPTH,"RESOURCE_LIMIT","Map depth")
        if r is None:return self.put(k,v,None,None)
        n=self.node(r);a,b=n["left"],n["right"]
        if k==n["key"]:return self.put(k,v,a,b)
        if k<n["key"]:
            a=self.set(a,k,v,depth+1);x=self.node(a)
            if self.priority(x)<self.priority(n):
                return self.put(x["key"],x["value"],x["left"],self.put(n["key"],n["value"],x["right"],b))
        else:
            b=self.set(b,k,v,depth+1);x=self.node(b)
            if self.priority(x)<self.priority(n):
                return self.put(x["key"],x["value"],self.put(n["key"],n["value"],a,x["left"]),x["right"])
        return self.put(n["key"],n["value"],a,b)
    def join(self,a,b,depth=0):
        require(depth<MAX_DEPTH,"RESOURCE_LIMIT","Map depth")
        if a is None:return b
        if b is None:return a
        x,y=self.node(a),self.node(b)
        if self.priority(x)<self.priority(y):
            return self.put(x["key"],x["value"],x["left"],self.join(x["right"],b,depth+1))
        return self.put(y["key"],y["value"],self.join(a,y["left"],depth+1),y["right"])
    def delete(self,r,k,depth=0):
        require(depth<MAX_DEPTH,"RESOURCE_LIMIT","Map depth")
        if r is None:return None
        n=self.node(r);a,b=n["left"],n["right"]
        if k==n["key"]:return self.join(a,b,depth+1)
        if k<n["key"]:a=self.delete(a,k,depth+1)
        else:b=self.delete(b,k,depth+1)
        return self.put(n["key"],n["value"],a,b)
