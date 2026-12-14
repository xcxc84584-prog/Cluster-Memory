"""Owner-gated external List inspection worker."""
from common import read_req,reply,emit,require
from .tasks.E_T002 import execute
def dispatch(r):
    require(r["target"]=="E" and r["operation"]=="list.inspect","UNSUPPORTED_OPERATION","Only List inspection is registered")
    return execute(r)
if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
