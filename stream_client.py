"""CLI-side binary stream consumer; only commits verified new output files."""
import os,sys,json,tempfile,subprocess,hashlib,time
from pathlib import Path
from common import ROOT,Fault,require,request
from security_wire import mac
from linker.stream_wire import receive
def download(payload,session,destination):
    plane=payload.get('data_plane','pipe'); require(plane in ('pipe','handle'),'INVALID_REQUEST','Unknown data plane')
    engine=payload.get('engine','python'); require(engine in ('python','cpp20','cpp20-pipeline') and (engine=='python' or plane=='handle'),'INVALID_REQUEST','C++20 requires handle data plane')
    dst=Path(destination).absolute(); require(dst.parent.is_dir(),'INVALID_DESTINATION','Output directory must exist')
    require(not os.path.lexists(dst),'DESTINATION_EXISTS','Output already exists; never overwrite')
    r=request('G','native.stream',payload); sid=session['session_id']; r['auth']={'session_id':sid,'tag':mac(session['secret'],{'session_id':sid,'request':r})}
    fd,tmp=tempfile.mkstemp(prefix='.cm-stream-',suffix='.part',dir=dst.parent); proc=None
    start=time.perf_counter(); received=0; digest=hashlib.sha256()
    try:
        with os.fdopen(fd,'w+b',buffering=0) as f:
            proc=subprocess.Popen([sys.executable,'-u','-m','linker.stream'],cwd=ROOT,stdin=subprocess.PIPE,stdout=f if plane=='handle' else subprocess.PIPE,stderr=subprocess.PIPE if plane=='handle' else subprocess.DEVNULL)
            control=proc.stderr if plane=='handle' else proc.stdout
            proc.stdin.write(json.dumps(r).encode('ascii')); proc.stdin.close()
            header=None; trailer=None
            while True:
                kind,data=receive(control)
                if kind==b'E':
                    e=json.loads(data); raise Fault(e.get('code','STREAM_FAILED'),e.get('message','Stream failed'))
                if kind==b'H':
                    require(header is None,'PROTOCOL_ERROR','Duplicate stream header'); header=json.loads(data)
                    require(header.get('request_id')==r['request_id'] and header.get('trace_id')==r['trace_id'],'PROTOCOL_ERROR','Stream header mismatch')
                    require(type(header.get('length'))==int and header['length']>=0,'PROTOCOL_ERROR','Invalid stream length')
                    require(header.get('offset')==payload.get('offset',0) and (payload.get('length') is None or header['length']==payload['length']),'PROTOCOL_ERROR','Range mismatch')
                elif kind==b'D':
                    require(plane=='pipe' and header is not None and len(data)>0 and received+len(data)<=header['length'],'PROTOCOL_ERROR','Unexpected binary frame')
                    require(f.write(data)==len(data),'WRITE_FAILED','Incomplete destination write')
                    digest.update(data); received+=len(data)
                else:
                    trailer=json.loads(data); require(header is not None and trailer.get('request_id')==r['request_id'] and trailer.get('trace_id')==r['trace_id'],'PROTOCOL_ERROR','Stream trailer mismatch')
                    require(trailer.get('data_plane')==plane and trailer.get('engine','python')==engine and header['length']==trailer.get('bytes'),'INTEGRITY_ERROR','Stream length or data plane mismatch'); break
            require(proc.wait(timeout=20)==0,'STREAM_FAILED','Stream worker failed')
            flush_start=time.perf_counter(); f.flush(); os.fsync(f.fileno()); flush_seconds=time.perf_counter()-flush_start
            verify_start=time.perf_counter()
            if plane=='handle':
                received=os.fstat(f.fileno()).st_size; f.seek(0); digest=hashlib.file_digest(f,'sha256')
            require(received==header['length'] and digest.hexdigest()==trailer.get('sha256'),'INTEGRITY_ERROR','Stream checksum or length mismatch')
            verify_seconds=time.perf_counter()-verify_start
        # Windows rename fails if the target already exists. No overwrite even in a race.
        if os.name=='nt': os.rename(tmp,dst)
        else: os.link(tmp,dst); os.unlink(tmp)
        elapsed=time.perf_counter()-start
        return dict(trailer,output=str(dst),elapsed_seconds=elapsed,output_flush_seconds=flush_seconds,output_verify_seconds=verify_seconds,throughput_mib_s=received/1048576/max(elapsed,1e-9))
    except (EOFError,ValueError,subprocess.TimeoutExpired) as e:
        raise Fault('STREAM_FAILED','Invalid or interrupted binary stream; output not committed') from e
    except FileExistsError as e: raise Fault('DESTINATION_EXISTS','Output already exists; never overwrite') from e
    finally:
        if proc is not None:
            if proc.poll() is None:
                # Closing the pipe signals the relay and worker; do not replay.
                (proc.stderr if plane=='handle' else proc.stdout).close()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            else: (proc.stderr if plane=='handle' else proc.stdout).close()
        try: os.unlink(tmp)
        except FileNotFoundError: pass
