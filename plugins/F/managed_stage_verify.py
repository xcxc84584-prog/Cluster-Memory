"""F independent fixture verification of a staged transformation.
Full traversal: correctness gate, not final TB hot path.
"""
from common import require
from linker.abc_wire import exact
from linker.managed_wire import digest,extent,number
from linker.abc_multi_wire import ranges
from .managed_tree import Tree
from .managed_origin_delta import origin_key
def merged(rows):
    out=[]
    for e in rows:
        e=extent(e)
        if out:
            a=out[-1];n=a["length"]
            if a["origin"]==e["origin"] and a["blob"]==e["blob"] and a["origin_offset"]+n==e["origin_offset"] and a["blob_offset"]+n==e["blob_offset"]:
                a["length"]+=e["length"];continue
        out.append(dict(e))
    return out
def verify(port,old,edit,origin,out):
    exact(out,("root","index","size","leaves"))
    t=Tree(port);p,d,n=(number(edit[k]) for k in ("p","d","bytes"))
    size=old["size"];root=old["root"]
    require(p<=size and d<=size-p,"OUT_OF_BOUNDS","Stage geometry")
    want=[]
    if "ranges" in edit:
        rr=ranges(edit["ranges"],size)
        require(n==0 and p==rr[0][0] and d==sum(b-a for a,b in rr),"INVALID_REQUEST","Multi-delete geometry")
        last=0
        for a,b in rr:
            want.extend(t.spans(root,last,a));last=b
        want.extend(t.spans(root,last,size))
    else:
        want=t.spans(root,0,p)
        if n:want.append(dict(origin=origin,origin_offset=0,length=n,blob=edit["blob"],blob_offset=0))
        want.extend(t.spans(root,p+d,size))
    audit=t.audit(out["root"]);actual=t.spans(out["root"],0,audit["size"])
    require(audit["size"]==out["size"]==size-d+n and audit["leaves"]==out["leaves"] and merged(want)==merged(actual),"STAGED_ROOT_MISMATCH","Candidate transformation")
    idx=port.get(out["index"]);exact(idx,("kind","root","parents","origins"))
    require(idx["kind"]=="origin-index/2" and idx["root"]==out["root"],"HASH_MISMATCH","Index root")
    parents={};origins={}
    def visit(k,depth):
        if k is None:return
        require(depth<=64,"RESOURCE_LIMIT","Tree depth")
        a=t.get(k)
        if a["kind"]=="leaf":
            e=a["extent"];origins[origin_key(e["origin"],e["origin_offset"])]=[e["origin"],e["origin_offset"],e["length"],k]
        else:
            for side in ("left","right"):
                child=a[side];require(child not in parents,"HASH_MISMATCH","Shared duplicate node")
                parents[child]=[k,side];visit(child,depth+1)
    visit(out["root"],1)
    def check_map(ref,expected):
        seen={}
        def walk(k,low,high,priority,depth):
            if k is None:return
            require(depth<=96 and len(seen)<len(expected),"HASH_MISMATCH","Map shape")
            a=port.get(k);exact(a,("kind","key","value","left","right","priority"))
            key=a["key"];pr=(a["priority"],key)
            require(a["kind"]=="origin-map/1" and type(key) is str and a["priority"]==digest(key) and
                    (low is None or low<key) and (high is None or key<high) and
                    (priority is None or priority<=pr) and key not in seen,"HASH_MISMATCH","Map ordering")
            seen[key]=a["value"];walk(a["left"],low,key,pr,depth+1);walk(a["right"],key,high,pr,depth+1)
        walk(ref,None,None,None,1)
        require(seen==expected,"HASH_MISMATCH","Map content")
    check_map(idx["parents"],parents);check_map(idx["origins"],origins)
    return actual
