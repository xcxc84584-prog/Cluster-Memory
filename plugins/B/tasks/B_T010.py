"""Owner UI descriptor Task."""
from common import call
from ..owner_ui_runtime import CP,VU,TrLog,run
TASK="B_T010"
ACTION="descriptor"
def AE(r,p):return call("MainCore","b.ui."+ACTION,p,r["trace_id"])
def execute(r):return run(r,TASK,ACTION,CP,VU,AE,TrLog)
