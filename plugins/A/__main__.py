"""A independent Linker worker: structural CRUD preparation, never execution."""
from common import require,read_req,reply,emit
from .tasks.A_T002 import execute as normalize
from .tasks.A_T003 import execute as prepare
def dispatch(r):
    require(r["target"]=="A" and r["operation"] in ("command.normalize","command.prepare"),
            "UNSUPPORTED_OPERATION","Unknown A command route")
    return (normalize if r["operation"]=="command.normalize" else prepare)(r)
if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
