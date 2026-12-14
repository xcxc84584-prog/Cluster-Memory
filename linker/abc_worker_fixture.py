"""Isolated ABC fixture worker. No key, storage access API, or live route."""
import sys
from common import require,reply,emit,Fault,validate_req
from linker.abc_wire import decode,exact,MAX_FRAME
def dispatch(r,role):
    exact(r,("protocol","request_id","trace_id","target","operation","payload"))
    require(r["target"]==role,"PROTOCOL_ERROR","Wrong worker target")
    op=r["operation"]
    if role=="A" and op=="command.normalize":
        from plugins.A.tasks.A_T001 import execute
    elif role=="B" and op=="footprint.evaluate":
        from plugins.B.tasks.B_T005 import execute
    elif role=="C" and op=="mutation.plan":
        from plugins.C.tasks.C_T003 import execute
    elif role=="C" and op=="delete.multi.plan":
        from plugins.C.tasks.C_T005 import execute
    elif role=="C" and op=="read.plan":
        from plugins.C.tasks.C_T004 import execute
    else:raise Fault("UNSUPPORTED_OPERATION","Fixture route not allowed")
    return execute(r["payload"])
def main():
    require(len(sys.argv)==2 and sys.argv[1] in ("A","B","C"),"INVALID_REQUEST","Worker role")
    raw=sys.stdin.buffer.read(MAX_FRAME+1)
    r=validate_req(decode(raw))
    emit(reply(r,lambda:dispatch(r,sys.argv[1])))
if __name__=="__main__":main()
