"""Signed local Owner read review list task."""
from common import call
from linker.external_read_review_wire import owner_body
from ..owner_ui_runtime import VU,TrLog,run
def CP(r,action):
    owner_body(r["payload"],action)
    return r["payload"]
def AE(r,p):return call("MainCore","b.read-review.list",p,r["trace_id"])
def execute(r):return run(r,"B_T017","list",CP,VU,AE,TrLog)
