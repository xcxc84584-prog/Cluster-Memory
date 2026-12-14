"""E_T006: bounded watch selection over a private authorized snapshot."""
from common import require
from linker.de_instance_wire import validate
from plugins.de_watch_selection import select
def CP(p):
    require(p.get("plugin")=="E" and p.get("action")=="instance.watch.scan","ACCESS_DENIED","Watch task")
    return validate(p)
def VU(p,fence):
    CP(p);fence()
def AE(p,doc,version):return select(p,doc,version)
def TrLog():return dict(task="E_T006",status="SUCCESS",vu="CHECKED")
def execute(p,doc,version,fence):
    VU(p,fence);result=AE(p,doc,version);fence();return result
