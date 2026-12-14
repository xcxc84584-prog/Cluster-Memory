"""F incremental fixture planner. No live authorization."""
from common import require
from linker.managed_wire import number
from .managed_tree import Tree
from .managed_origin_delta import IncrementalIndex

def plan(port,old,command,origin):
    t=Tree(port);root=old["root"] if old else None
    p,d,n=(number(command[k]) for k in ("p","d","bytes"));blob=command["blob"]
    require((n==0)==(blob is None) and (d or n or old is None),"INVALID_REQUEST","Invalid/no-op mutation")
    prev=None
    if old:
        idx=port.get(old["index"])
        if idx.get("kind")=="origin-index/2":prev=IncrementalIndex(t,root,old["index"])
        else:
            require(idx.get("kind")=="origin-index/1" and idx.get("root")==root,"MAPPING_UNAVAILABLE","Old index")
            ref,_=IncrementalIndex.update(t,root);prev=IncrementalIndex(t,root,ref)
    es=[dict(origin=origin,origin_offset=0,length=n,blob=blob,blob_offset=0)] if n else []
    new=t.splice(root,p,d,es)
    ref,_=IncrementalIndex.update(t,new,prev)
    size,_,leaves=t.stats(new)
    return dict(root=new,index=ref,size=size,leaves=leaves)
