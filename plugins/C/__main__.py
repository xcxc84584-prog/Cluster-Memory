"""Independent C point locator worker. No mutation routes."""
from common import require,read_req,reply,emit
from .tasks import C_T007,C_T008
ROUTES={"locate.calculate":C_T007.execute,"locate.reverse":C_T008.execute}
def dispatch(r):
    require(r["target"]=="C" and r["operation"] in ROUTES,"UNSUPPORTED_OPERATION","Unknown C route")
    return ROUTES[r["operation"]](r)
if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
