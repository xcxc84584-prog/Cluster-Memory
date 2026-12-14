"""One-shot binary data-plane Linker. Never imports plugin business logic."""
import sys,subprocess,shutil,json
from common import ROOT,validate_req,require,Fault
from .stream_wire import meta
from f_limits import OP
def main():
    out=sys.stdout.buffer; control=out; p=None
    try:
        r=validate_req(json.loads(sys.stdin.buffer.read(65537)))
        require(r['target']=='G' and r['operation'] in ('native.stream',OP),'UNSUPPORTED_OPERATION','Invalid stream target')
        plane=r['payload'].get('data_plane','pipe'); require(plane in ('pipe','handle'),'INVALID_REQUEST','Unknown data plane')
        require(r['operation']!=OP or plane=='handle','INVALID_REQUEST','Range stream requires raw handle')
        if plane=='handle':
            control=sys.stderr.buffer
            p=subprocess.Popen([sys.executable,'-u','-m','plugins.G.stream_worker'],cwd=ROOT,stdin=subprocess.PIPE,stdout=out,stderr=control)
        else:
            p=subprocess.Popen([sys.executable,'-u','-m','plugins.G.stream_worker'],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        p.stdin.write(json.dumps(r).encode('ascii')); p.stdin.close()
        if plane=='pipe': shutil.copyfileobj(p.stdout,out,1024*1024); out.flush()
        return p.wait()
    except (Fault,ValueError,OSError):
        try: meta(control,b'E',{'code':'STREAM_LINKER_FAILED','message':'Stream Linker failed; no automatic replay'})
        except OSError: pass
        return 1
    finally:
        if p is not None:
            if p.poll() is None: p.kill()
            p.wait()
            if p.stdout is not None: p.stdout.close()
if __name__=='__main__': sys.exit(main())
