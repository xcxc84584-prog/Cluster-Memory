"""F fixture multi-delete planner; reverse order preserves original coordinates."""
from common import require
from linker.abc_multi_wire import ranges
from .managed_tree import Tree
from .managed_origin_delta import IncrementalIndex
from .managed_publish_delta import plan as single
def plan(port,old,command,origin):
    if "ranges" not in command:return single(port,old,command,origin)
    require(old is not None and command["bytes"]==0 and command["blob"] is None,"INVALID_REQUEST","Multi-delete only")
    t=Tree(port);root=old["root"];rr=ranges(command["ranges"],old["size"])
    idx=port.get(old["index"])
    if idx.get("kind")=="origin-index/1":
        require(idx.get("root")==root,"MAPPING_UNAVAILABLE","Old index")
        ref,_=IncrementalIndex.update(t,root)
    else:ref=old["index"]
    prev=IncrementalIndex(t,root,ref);new=root
    for a,b in reversed(rr):new=t.splice(new,a,b-a,[])
    ref,_=IncrementalIndex.update(t,new,prev)
    size,_,leaves=t.stats(new)
    return dict(root=new,index=ref,size=size,leaves=leaves)

plan.supports_multi_delete=True
