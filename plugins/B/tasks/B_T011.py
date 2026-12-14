"""Owner managed storage bootstrap Task."""
from common import call
from linker.managed_owner_wire import body
from ..owner_ui_runtime import VU,TrLog,run
TASK="B_T011"
ACTION="bootstrap"
def CP(r,action):
    body(r["payload"],action)
    return r["payload"]
def AE(r,p):return call("MainCore","b.managed."+ACTION,p,r["trace_id"])
def execute(r):return run(r,TASK,ACTION,CP,VU,AE,TrLog)
