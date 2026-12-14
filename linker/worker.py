"""Private worker wire protocol: one independent process per plugin."""
import sys,json
from common import reply,validate_req
from .pipe_client import MAX_FRAME
def main():
    target=sys.argv[1]
    if target=='G':
        from plugins.G.__main__ import dispatch
    elif target=='MainCore':
        from maincore.__main__ import dispatch
    else: return 2
    while True:
        line=sys.stdin.buffer.readline(MAX_FRAME+2)
        if not line: return 0
        if len(line)>MAX_FRAME+1: return 2
        try:
            req=validate_req(json.loads(line))
            if req['target']!=target: return 2
            rep=reply(req,lambda:dispatch(req))
            data=json.dumps(rep,ensure_ascii=True,separators=(',',':')).encode('ascii')
            if len(data)>MAX_FRAME:
                data=json.dumps(dict(protocol='linker/1',request_id=req['request_id'],trace_id=req['trace_id'],status='error',code='RESOURCE_LIMIT',message='Response exceeds frame limit')).encode('ascii')
            sys.stdout.buffer.write(data+b'\n'); sys.stdout.buffer.flush()
        except (ValueError,OSError): return 2
if __name__=='__main__': sys.exit(main())
