"""Internal Owner approval EC. No external dispatcher registration."""
import time
from maincore.apm_owner import verify_owner
from plugins.B.tasks.B_T006 import transition
from plugins.F.managed_tree import Tree

def apply(store,body,signature,*,clock=time.time):
    return store.owner_approval(body,signature,verify_owner,transition,Tree,clock)
