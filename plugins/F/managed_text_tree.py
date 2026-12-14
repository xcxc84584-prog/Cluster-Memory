"""F text-weighted COW tree, scalar-aligned leaves, fixture data reader only."""
from common import require
from linker.abc_wire import revision
from linker.managed_wire import extent,digest,MAX_SIZE
from .managed_tree import Tree,MAX_DEPTH,MAX_LEAVES
from .managed_text import summarize,merge,ENC
class TextTree(Tree):
    def __init__(self,port,encoding,reader):
        super().__init__(port);require(encoding in ENC,"INVALID_ENCODING","Unsupported text encoding")
        self.encoding=encoding;self.reader=reader
    def get(self,key):
        revision(key);self.reads+=1;n=self.port.get(key)
        require(digest(n)==key and n.get("encoding")==self.encoding,"HASH_MISMATCH","Text node identity")
        kind=n.get("kind")
        require(kind in ("leaf","branch"),"INVALID_REQUEST","Text node kind")
        require(set(n)=={"kind","bytes","height","leaves","encoding","summary"}|({"extent"} if kind=="leaf" else {"left","right"}),"INVALID_REQUEST","Text node fields")
        require(all(type(n[k]) is int for k in ("bytes","height","leaves")) and 0<n["bytes"]<=MAX_SIZE and 0<n["height"]<=MAX_DEPTH and 0<n["leaves"]<=MAX_LEAVES,"RESOURCE_LIMIT","Text node bounds")
        s=n["summary"]
        require(s["bytes"]==n["bytes"] and 0<s["scalars"]<=s["bytes"] and 0<=s["breaks"]<=s["scalars"] and 0<=s["tail"]<=s["scalars"],"HASH_MISMATCH","Text summary")
        if kind=="leaf":
            e=extent(n["extent"]);require(e["length"]==n["bytes"] and n["height"]==n["leaves"]==1,"HASH_MISMATCH","Text leaf")
        else:revision(n["left"]);revision(n["right"])
        return n
    def leaf(self,e):
        e=extent(e);data=self.reader(e)
        require(type(data) is bytes and len(data)==e["length"],"HASH_MISMATCH","Leaf bytes")
        return self.put(dict(kind="leaf",bytes=e["length"],height=1,leaves=1,extent=e,encoding=self.encoding,summary=summarize(data,self.encoding)))
    def branch(self,l,r):
        if l is None:return r
        if r is None:return l
        a,b=self.get(l),self.get(r)
        n=a["bytes"]+b["bytes"];h=max(a["height"],b["height"])+1;c=a["leaves"]+b["leaves"]
        require(n<=MAX_SIZE and h<=MAX_DEPTH and c<=MAX_LEAVES,"RESOURCE_LIMIT","Tree capacity")
        require(abs(a["height"]-b["height"])<=1,"INVALID_REQUEST","AVL imbalance")
        return self.put(dict(kind="branch",bytes=n,height=h,leaves=c,left=l,right=r,encoding=self.encoding,summary=merge(a["summary"],b["summary"])))
    def summary(self,root):
        return self.get(root)["summary"] if root else summarize(b"",self.encoding)
    def boundary(self,root,p):
        size=self.stats(root)[0];require(0<=p<=size,"OUT_OF_BOUNDS","Text gap")
        if p==0 or p==size:return
        a,b=self.locate(root,p-1),self.locate(root,p)
        left=self.reader(a["extent"]);right=self.reader(b["extent"])
        # Strict decoding both sides also rejects cutting a UTF scalar.
        lo=a["offset"]+1;hi=b["offset"]
        x=summarize(left[:lo],self.encoding)
        y=summarize(right[hi:],self.encoding)
        require(not(x["last_cr"] and y["first_lf"]),"INVALID_BOUNDARY","Cannot split CRLF")
    def splice(self,root,p,d,new_extents):
        from linker.managed_wire import number
        p,d=number(p),number(d)
        self.boundary(root,p);self.boundary(root,p+d)
        return super().splice(root,p,d,new_extents)
