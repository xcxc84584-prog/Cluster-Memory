"""F immutable weighted AVL extent rope, fixture metadata only.
The node port is injected: F never opens G's database or a source path.
"""
from common import require
from linker.abc_wire import revision
from linker.managed_wire import digest,extent,number,MAX_SIZE
MAX_LEAVES=65536
MAX_DEPTH=64

class Tree:
    def __init__(self,port):
        self.port=port;self.reads=0;self.puts=0
    def get(self,key):
        revision(key);self.reads+=1
        n=self.port.get(key)
        require(type(n) is dict and digest(n)==key,"HASH_MISMATCH","Tree object digest")
        kind=n.get("kind")
        require(kind in ("leaf","branch"),"INVALID_REQUEST","Invalid node kind")
        fields={"kind","bytes","height","leaves"}|({"extent"} if kind=="leaf" else {"left","right"})
        require(set(n)==fields,"INVALID_REQUEST","Invalid node fields")
        require(all(type(n[k]) is int for k in ("bytes","height","leaves")) and
                0<n["bytes"]<=MAX_SIZE and 0<n["height"]<=MAX_DEPTH and
                0<n["leaves"]<=MAX_LEAVES,"RESOURCE_LIMIT","Invalid tree summary")
        if kind=="leaf":
            e=extent(n["extent"])
            require(n["height"]==n["leaves"]==1 and e["length"]==n["bytes"],"INVALID_REQUEST","Leaf summary")
        else:
            revision(n["left"]);revision(n["right"])
            require(n["height"]>=2 and n["leaves"]>=2,"INVALID_REQUEST","Branch summary")
        return n
    def put(self,n):
        key=digest(n);self.port.put(key,n);self.puts+=1;return key
    def stats(self,key):
        if key is None:return (0,0,0)
        n=self.get(key);return n["bytes"],n["height"],n["leaves"]
    def leaf(self,e):
        e=extent(e)
        require(e["origin"]<=2**53-1,"RESOURCE_LIMIT","Fixture origin ID budget")
        return self.put(dict(kind="leaf",bytes=e["length"],height=1,leaves=1,extent=e))
    def branch(self,l,r):
        if l is None:return r
        if r is None:return l
        a,h,c=self.stats(l);b,j,d=self.stats(r)
        require(a+b<=MAX_SIZE and c+d<=MAX_LEAVES and max(h,j)<MAX_DEPTH,"RESOURCE_LIMIT","Tree capacity")
        require(abs(h-j)<=1,"INVALID_REQUEST","Unbalanced branch")
        return self.put(dict(kind="branch",bytes=a+b,height=max(h,j)+1,leaves=c+d,left=l,right=r))
    def children(self,key):
        n=self.get(key);require(n["kind"]=="branch","INVALID_REQUEST","Branch required")
        return n["left"],n["right"]
    def height(self,key):return self.stats(key)[1]
    def balance(self,l,r):
        h,j=self.height(l),self.height(r)
        if abs(h-j)<=1:return self.branch(l,r)
        require(abs(h-j)==2,"INVALID_REQUEST","Unexpected AVL imbalance")
        if h>j:
            a,b=self.children(l)
            if self.height(a)>=self.height(b):
                return self.branch(a,self.branch(b,r))
            c,d=self.children(b)
            return self.branch(self.branch(a,c),self.branch(d,r))
        a,b=self.children(r)
        if self.height(b)>=self.height(a):
            return self.branch(self.branch(l,a),b)
        c,d=self.children(a)
        return self.branch(self.branch(l,c),self.branch(d,b))
    def join(self,l,r):
        if l is None:return r
        if r is None:return l
        h,j=self.height(l),self.height(r)
        if h>j+1:
            a,b=self.children(l);return self.balance(a,self.join(b,r))
        if j>h+1:
            a,b=self.children(r);return self.balance(self.join(l,a),b)
        return self.branch(l,r)
    def build(self,extents):
        require(type(extents) is list and len(extents)<=MAX_LEAVES,"RESOURCE_LIMIT","Extent budget")
        def rec(lo,hi):
            if lo==hi:return None
            if hi-lo==1:return self.leaf(extents[lo])
            mid=(lo+hi)//2;return self.branch(rec(lo,mid),rec(mid,hi))
        return rec(0,len(extents))
    def split(self,key,pos):
        pos=number(pos);size,_,_=self.stats(key)
        require(pos<=size,"OUT_OF_BOUNDS","Split position")
        if pos==0:return None,key
        if pos==size:return key,None
        n=self.get(key)
        if n["kind"]=="leaf":
            e=n["extent"];a=dict(e,length=pos)
            b=dict(e,length=e["length"]-pos,origin_offset=e["origin_offset"]+pos,blob_offset=e["blob_offset"]+pos)
            return self.leaf(a),self.leaf(b)
        l,r=n["left"],n["right"];w=self.stats(l)[0]
        if pos<w:
            a,b=self.split(l,pos);return a,self.join(b,r)
        if pos>w:
            a,b=self.split(r,pos-w);return self.join(l,a),b
        return l,r
    def splice(self,key,p,d,new_extents):
        # New origin identity is assigned by caller fixture. Authenticity and
        # cross-version no-reuse enforcement belong to later FG/B integration.
        p,d=number(p),number(d);n=self.stats(key)[0]
        require(p<=n and d<=n-p,"OUT_OF_BOUNDS","Splice range")
        inserted=self.build(new_extents)
        require(self.stats(inserted)[0]<=MAX_SIZE-(n-d),"RESOURCE_LIMIT","Splice capacity")
        l,tail=self.split(key,p);_,r=self.split(tail,d)
        return self.join(self.join(l,inserted),r)
    def locate(self,key,pos):
        pos=number(pos);require(pos<self.stats(key)[0],"OUT_OF_BOUNDS","Byte position")
        base=0;path=[]
        for _ in range(MAX_DEPTH):
            n=self.get(key)
            if n["kind"]=="leaf":
                e=n["extent"];return dict(extent=e,leaf=key,path=path,start=base,offset=pos,
                                         origin_offset=e["origin_offset"]+pos,blob_offset=e["blob_offset"]+pos)
            l,r=n["left"],n["right"];w=self.stats(l)[0]
            if pos<w:key=l;path.append(0)
            else:key=r;path.append(1);pos-=w;base+=w
        require(False,"RESOURCE_LIMIT","Tree depth")
    def spans(self,key,start,end,limit=MAX_LEAVES):
        start,end=number(start),number(end)
        require(type(limit) is int and 0<=limit<=MAX_LEAVES,"RESOURCE_LIMIT","Range result limit")
        require(start<=end<=self.stats(key)[0],"OUT_OF_BOUNDS","Range position")
        out=[]
        def visit(k,lo,hi,depth):
            if lo==hi:return
            require(depth<=MAX_DEPTH,"RESOURCE_LIMIT","Tree depth")
            n=self.get(k)
            if n["kind"]=="leaf":
                require(len(out)<limit,"RESOURCE_LIMIT","Range result limit")
                e=n["extent"];out.append(dict(e,length=hi-lo,origin_offset=e["origin_offset"]+lo,blob_offset=e["blob_offset"]+lo));return
            l,r=n["left"],n["right"];w=self.stats(l)[0]
            if lo<w:visit(l,lo,min(hi,w),depth+1)
            if hi>w:visit(r,max(0,lo-w),hi-w,depth+1)
        if start<end:visit(key,start,end,1)
        return out
    def audit(self,key):
        # Full validation for fixture acceptance only, not the hot path.
        rows=[]
        def visit(k,path,depth):
            if k is None:return 0,0,0
            require(depth<=MAX_DEPTH,"RESOURCE_LIMIT","Tree depth")
            n=self.get(k)
            if n["kind"]=="leaf":
                e=n["extent"];rows.append([e["origin"],e["origin_offset"],e["origin_offset"]+e["length"],k,path]);return n["bytes"],1,1
            a,h,c=visit(n["left"],path+[0],depth+1);b,j,d=visit(n["right"],path+[1],depth+1)
            require(abs(h-j)<=1 and (a+b,max(h,j)+1,c+d)==(n["bytes"],n["height"],n["leaves"]),"HASH_MISMATCH","Tree summary differs")
            return a+b,max(h,j)+1,c+d
        size,h,count=visit(key,[],1);rows.sort(key=lambda x:(x[0],x[1]))
        for a,b in zip(rows,rows[1:]):
            require(a[0]!=b[0] or a[2]<=b[1],"INVALID_REQUEST","Duplicate origin bytes")
        return dict(root=key,size=size,height=h,leaves=count,origin_entries=rows)
    def rank(self,root,leaf,path):
        require(type(path) is list and len(path)<MAX_DEPTH and all(type(x) is int and x in (0,1) for x in path),"INVALID_REQUEST","Invalid path")
        key=root;base=0
        for direction in path:
            l,r=self.children(key)
            if direction:base+=self.stats(l)[0];key=r
            else:key=l
        n=self.get(key)
        require(key==leaf and n["kind"]=="leaf","MAPPING_UNAVAILABLE","Root path mismatch")
        return base,n["extent"]
