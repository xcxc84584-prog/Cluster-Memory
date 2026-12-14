"""Owner-gated external List and private index worker."""
from common import read_req,reply,emit,require
from linker.de_index_wire import OPS
from .tasks.D_T002 import execute as inspect
from .tasks.D_T003 import execute as index
def dispatch(r):
    require(r["target"]=="D","UNSUPPORTED_OPERATION","Wrong component")
    if r["operation"]=="list.inspect":return inspect(r)
    require(r["operation"].startswith("index.") and r["operation"][6:] in OPS,"UNSUPPORTED_OPERATION","Unknown index route")
    return index(r)
if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
