"""F root-bound incremental reverse index: origin -> leaf -> parent edges.
Only changed paths and removed subtrees are visited. Trusted fixture roots only.
"""
from common import require
from linker.managed_wire import digest,number
from .managed_map import Map
from .managed_tree import MAX_DEPTH

def origin_key(o,i):return f"{o:016x}:{i:016x}"
class IncrementalIndex:
    def __init__(self,tree,root,ref):
        self.tree=tree;self.map=Map(tree.port);self.root=root
        obj=tree.port.get(ref)
        require(obj.get("kind")=="origin-index/2" and obj.get("root")==root and digest(obj)==ref,"MAPPING_UNAVAILABLE","Index root mismatch")
        self.parents=obj["parents"];self.origins=obj["origins"]
    @classmethod
    def update(cls,tree,new,old=None):
        m=Map(tree.port);parents=old.parents if old else None;origins=old.origins if old else None
        oldroot=old.root if old else None
        # Old map is exact: all non-root nodes have one parent.
        shared=set();added={};edges={};removed=[]
        def scan(k,depth):
            if k is None:return
            require(depth<=MAX_DEPTH,"RESOURCE_LIMIT","Tree depth")
            require(k not in shared and k not in added,"INVALID_REQUEST","Duplicate subtree")
            if k==oldroot or (old and m.get(old.parents,k) is not None):
                shared.add(k);return
            n=tree.get(k);added[k]=n
            if n["kind"]=="branch":
                for side in ("left","right"):
                    child=n[side];edges[child]=[k,side];scan(child,depth+1)
        def drop(k,depth):
            if k is None or k in shared:return
            require(depth<=MAX_DEPTH,"RESOURCE_LIMIT","Tree depth")
            n=tree.get(k);removed.append((k,n))
            if n["kind"]=="branch":drop(n["left"],depth+1);drop(n["right"],depth+1)
        scan(new,1);drop(oldroot,1)
        for k,n in removed:
            parents=m.delete(parents,k)
            if n["kind"]=="leaf":
                e=n["extent"];origins=m.delete(origins,origin_key(e["origin"],e["origin_offset"]))
        for k,n in added.items():
            if n["kind"]=="leaf":
                e=n["extent"];key=origin_key(e["origin"],e["origin_offset"])
                require(m.get(origins,key) is None,"INVALID_REQUEST","Duplicate origin start")
                origins=m.set(origins,key,[e["origin"],e["origin_offset"],e["length"],k])
        for child,edge in edges.items():parents=m.set(parents,child,edge)
        if new is not None:parents=m.delete(parents,new)
        obj=dict(kind="origin-index/2",root=new,parents=parents,origins=origins)
        ref=digest(obj);tree.port.put(ref,obj)
        return ref,dict(added=len(added),removed=len(removed),shared=len(shared))
    def locate(self,origin,offset):
        origin,offset=number(origin),number(offset)
        row=self.map.floor(self.origins,origin_key(origin,offset))
        if row is None:return None
        o,a,n,key=row[1]
        if o!=origin or not a<=offset<a+n:return None
        leaf=self.tree.get(key);e=leaf["extent"]
        require((o,a,n)==(e["origin"],e["origin_offset"],e["length"]),"HASH_MISMATCH","Leaf identity")
        base=offset-a
        for _ in range(MAX_DEPTH):
            if key==self.root:return base
            edge=self.map.get(self.parents,key)
            require(edge is not None,"MAPPING_UNAVAILABLE","Missing parent")
            parent,side=edge;n=self.tree.get(parent)
            require(side in ("left","right") and n["kind"]=="branch" and n[side]==key,"HASH_MISMATCH","Parent edge")
            if side=="right":base+=self.tree.stats(n["left"])[0]
            key=parent
        require(False,"RESOURCE_LIMIT","Parent depth")
