"""Internal Owner approval EC. No external dispatcher registration."""
import time
from maincore.apm_owner import verify_owner,verify_gap
from plugins.B.tasks.B_T006 import transition
from plugins.F.managed_tree import Tree

def apply(store,body,signature,*,clock=time.time):
    return store.owner_approval(body,signature,verify_owner,transition,Tree,clock)

def apply_gap(store,body,signature,*,clock=time.time):
    return store.owner_gap(body,signature,verify_gap,clock)
