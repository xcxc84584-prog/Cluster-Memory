"""F root-bound reverse index prototype. Rebuild is O(n log n), not incremental."""
from bisect import bisect_right
from common import require
from linker.abc_wire import revision
from linker.managed_wire import digest,number
from .managed_tree import MAX_LEAVES
class OriginIndex:
    def __init__(self,tree,root,ref):
        self.tree=tree;self.root=root
        revision(ref);obj=tree.port.get(ref)
        require(digest(obj)==ref and obj.get("kind")=="origin-index/1" and obj.get("root")==root,"MAPPING_UNAVAILABLE","Index root mismatch")
        rows=obj.get("rows")
        require(type(rows) is list and len(rows)<=MAX_LEAVES,"RESOURCE_LIMIT","Index budget")
        self.rows=rows;self.keys=[(r[0],r[1]) for r in rows]
    @classmethod
    def build(cls,tree,root):
        a=tree.audit(root)
        obj=dict(kind="origin-index/1",root=root,rows=a["origin_entries"])
        ref=digest(obj);tree.port.put(ref,obj);return ref
    def locate(self,origin,offset):
        origin,offset=number(origin),number(offset)
        i=bisect_right(self.keys,(origin,offset))-1
        if i<0:return None
        o,a,b,leaf,path=self.rows[i]
        if o!=origin or offset>=b:return None
        pos,e=self.tree.rank(self.root,leaf,path)
        require(e["origin"]==o and e["origin_offset"]==a and a+e["length"]==b,"HASH_MISMATCH","Reverse index identity")
        return pos+offset-a
