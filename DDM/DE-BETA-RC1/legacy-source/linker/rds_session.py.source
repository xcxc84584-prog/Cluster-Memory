"""MainCore-internal RDS interface; never accepts client history."""
from plugins.RDS.tasks.RDS_T003 import schema,execute,reserve,preflight
from linker.managed_wire import digest

def owner(sid,eid,tecc,version,plugin,scope,bound):
    return digest([sid,eid,tecc,version,plugin,scope,list(bound)])
