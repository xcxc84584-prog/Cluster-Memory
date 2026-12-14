"""B independent owner UI adapter. Authority remains in MainCore."""
from common import require,read_req,reply,emit
from .tasks import B_T008,B_T009,B_T010
ROUTES={"ui.replace":B_T008.execute,"ui.inspect":B_T009.execute,"ui.descriptor":B_T010.execute}
def dispatch(r):
    require(r["target"]=="B" and r["operation"] in ROUTES,"UNSUPPORTED_OPERATION","Unknown B owner UI route")
    return ROUTES[r["operation"]](r)
if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
