"""B independent owner UI adapter. Authority remains in MainCore."""
from common import require,read_req,reply,emit
from .tasks import B_T008,B_T009,B_T010,B_T011,B_T012,B_T013,B_T014,B_T015,B_T016,B_T017,B_T018
ROUTES={"ui.replace":B_T008.execute,"ui.inspect":B_T009.execute,"ui.descriptor":B_T010.execute,"managed.bootstrap":B_T011.execute,"managed.replace":B_T012.execute,"managed.inspect":B_T013.execute,"managed.inventory":B_T014.execute,"managed.adopt":B_T015.execute,"managed.gap":B_T016.execute,"read-review.list":B_T017.execute,"read-review.decide":B_T018.execute}
def dispatch(r):
    require(r["target"]=="B" and r["operation"] in ROUTES,"UNSUPPORTED_OPERATION","Unknown B owner UI route")
    return ROUTES[r["operation"]](r)
if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
