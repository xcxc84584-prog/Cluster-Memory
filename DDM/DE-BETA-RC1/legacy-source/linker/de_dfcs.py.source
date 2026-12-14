"""Internal DFCS Linker interface. MainCore supplies authenticated scope."""
from plugins.G.tasks.GDFCS_T005 import schema,execute,check,complete,release
from linker.managed_wire import digest

def owner(sid,eid,tecc,version,plugin,scope,bound):
    return digest(["dfcs-intent/1",sid,eid,tecc,version,plugin,scope,list(bound)])
