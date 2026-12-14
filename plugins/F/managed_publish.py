"""F fixture plan, using an injected node port. No DB, no G import, no permits."""
from common import require
from linker.managed_wire import number,MAX_SIZE
from .managed_tree import Tree
from .managed_origin import OriginIndex

def plan(port,old,command,origin):
    t=Tree(port)
    root=old["root"] if old else None
    p,d=number(command["p"]),number(command["d"])
    blob=command["blob"];n=number(command["bytes"])
    require((n==0)==(blob is None),"INVALID_REQUEST","Blob/length mismatch")
    require(d or n or old is None,"INVALID_REQUEST","No-op mutation")
    if old is None:require(p==d==0,"OUT_OF_BOUNDS","Create position")
    es=[dict(origin=origin,origin_offset=0,length=n,blob=blob,blob_offset=0)] if n else []
    new=t.splice(root,p,d,es)
    audit=t.audit(new)
    index=OriginIndex.build(t,new)
    return dict(root=new,index=index,size=audit["size"],leaves=audit["leaves"])
