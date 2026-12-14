"""Persistent bounded worker, no authority key or storage API."""
import sys
from common import require,reply,validate_req
from .abc_pool_wire import ROUTES,receive,encode
from .abc_worker_fixture import dispatch
def handle(r,role):
    require(r["target"]==role and r["operation"] in ROUTES[role],"UNSUPPORTED_OPERATION","Worker route")
    if role=="C" and r["operation"]=="compact.plan":
        from plugins.C.tasks.C_T006 import execute
        return execute(r["payload"])
    if role=="B" and r["operation"]=="apm.evaluate":
        from plugins.B.tasks.B_T006 import execute
        return execute(r["payload"])
    return dispatch(r,role)
def main():
    require(len(sys.argv)==2 and sys.argv[1] in ROUTES,"INVALID_REQUEST","Worker role")
    role=sys.argv[1]
    while True:
        try:r=validate_req(receive(sys.stdin.buffer))
        except EOFError:return
        frame=encode(reply(r,lambda:handle(r,role)))
        sys.stdout.buffer.write(frame);sys.stdout.buffer.flush()
if __name__=="__main__":main()
