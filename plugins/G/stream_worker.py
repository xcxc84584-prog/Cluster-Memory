"""G stream EC. Separate data worker; control always routed through Linker."""
import sys,json,traceback
from pathlib import Path
from common import validate_req,Fault,require
from .runtime import Context
from .tasks.G2_T010 import execute
from .tasks.G2_T012 import execute as execute_range
from f_limits import OP
from linker.stream_wire import meta
def main():
    out=sys.stdout.buffer; control=out; c=None
    try:
        r=validate_req(json.loads(sys.stdin.buffer.read(65537)))
        require(r['target']=='G' and r['operation'] in ('native.stream',OP),'UNSUPPORTED_OPERATION','Invalid operation')
        plane=r['payload'].get('data_plane','pipe'); require(plane in ('pipe','handle'),'INVALID_REQUEST','Unknown data plane')
        if plane=='handle': control=sys.stderr.buffer
        require(r['operation']!=OP or plane=='handle','INVALID_REQUEST','Range stream requires raw handle')
        c=Context(r); c.log('USER',None,operation=r['operation']); c.log('EC',None,status='started')
        try:
            result=(execute_range if r['operation']==OP else execute)(c,r['payload'],out,control)
            c.log('EC',None,status='success')
        except Exception:
            c.log('EC',None,status='error'); raise
        finally:
            try: c.flush()
            finally: c.db.close()
        meta(control,b'T',result); return 0
    except Exception as e:
        try: meta(control,b'E',{'code':getattr(e,'code','STREAM_FAILED'),'message':str(e) if isinstance(e,Fault) else ('Stream failed (%s at %s:%s); partial output not committed' % (type(e).__name__,Path(traceback.extract_tb(e.__traceback__)[-1].filename).name,traceback.extract_tb(e.__traceback__)[-1].lineno))})
        except OSError: pass
        return 1
if __name__=='__main__': sys.exit(main())
