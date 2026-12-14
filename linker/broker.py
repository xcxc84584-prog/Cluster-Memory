"""Opt-in foreground broker; independent, lazy, serial workers per target."""
import os,sys,json,threading,subprocess,queue,time,secrets
from multiprocessing.connection import Listener
from multiprocessing import AuthenticationError
from common import ROOT,state_dir,Fault,require,reply,validate_req
from .pipe_client import endpoint,key_path,MAX_FRAME
class Worker:
    def __init__(self,target):
        self.target=target; self.lock=threading.Lock(); self.p=None; self.starts=0; self.calls=0
    def spawn(self):
        env=dict(os.environ,CM_HOME=str(state_dir()),CM_TRANSPORT='pipe')
        self.p=subprocess.Popen([sys.executable,'-u','-m','linker.worker',self.target],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,cwd=ROOT,env=env)
        self.starts+=1; self.inbox=queue.Queue(maxsize=2)
        p=self.p; inbox=self.inbox
        def reader():
            try:
                while True:
                    line=p.stdout.readline(MAX_FRAME+2)
                    if not line or len(line)>MAX_FRAME+1: break
                    inbox.put(line,timeout=1)
            except (OSError,queue.Full): pass
            finally:
                try: inbox.put_nowait(None)
                except queue.Full: pass
        threading.Thread(target=reader,daemon=True).start()
    def close(self):
        p=self.p; self.p=None
        if p is not None:
            try:
                p.stdin.close(); p.wait(timeout=2)
            except (OSError,subprocess.TimeoutExpired):
                p.kill(); p.wait(timeout=5)
            finally: p.stdout.close()
    def call(self,r):
        # Fail fast on concurrent G work, leaving MainCore available for nested calls.
        require(self.lock.acquire(timeout=0 if self.target=='G' else 10),'RUNTIME_BUSY','Target worker busy; request was not dispatched')
        try:
            if self.p is None or self.p.poll() is not None: self.close(); self.spawn()
            data=json.dumps(r,ensure_ascii=True,separators=(',',':')).encode('ascii')
            require(len(data)<=MAX_FRAME,'RESOURCE_LIMIT','Request frame too large')
            try:
                self.p.stdin.write(data+b'\n'); self.p.stdin.flush()
                line=self.inbox.get(timeout=100); require(line is not None,'PLUGIN_UNAVAILABLE','Worker exited; request outcome may be unknown')
                result=json.loads(line); require(result.get('request_id')==r['request_id'] and result.get('trace_id')==r['trace_id'],'PROTOCOL_ERROR','Worker response mismatch')
                self.calls+=1; return result
            except (OSError,ValueError,queue.Empty,Fault) as e:
                self.close(); raise Fault('PLUGIN_UNAVAILABLE','Worker failed; no automatic replay') from e
        finally: self.lock.release()
    def status(self):
        return dict(pid=self.p.pid if self.p and self.p.poll() is None else None,starts=self.starts,calls=self.calls)
def serve():
    import msvcrt
    addr=endpoint(); folder=key_path().parent; folder.mkdir(parents=True,exist_ok=True)
    with (folder/'broker.lock').open('a+b') as lock:
        if lock.tell()==0: lock.write(b'0'); lock.flush()
        lock.seek(0)
        try: msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        except OSError: raise Fault('RUNTIME_RUNNING','Broker already owns this state directory')
        try:
            # Fresh transport key for each broker lifecycle, never emitted.
            key=secrets.token_bytes(32); tmp=folder/'transport.tmp'; tmp.write_bytes(key); os.replace(tmp,key_path())
            workers={t:Worker(t) for t in ('G','MainCore')}
            stopping=threading.Event(); draining=threading.Event(); capacity=threading.BoundedSemaphore(32); active=set(); guard=threading.Lock(); inflight=0
            with Listener(addr,family='AF_PIPE',authkey=key) as listener:
                def handle(conn):
                    nonlocal inflight
                    stop_after=False
                    try:
                        with conn:
                            if not conn.poll(5): return
                            r=validate_req(json.loads(conn.recv_bytes(MAX_FRAME)))
                            def dispatch():
                                nonlocal inflight,stop_after
                                if r['target']=='Runtime':
                                    require(r['operation'] in ('status','stop'),'UNSUPPORTED_OPERATION','Unknown runtime operation')
                                    with guard:
                                        if r['operation']=='stop':
                                            require(not draining.is_set() and inflight==0,'RUNTIME_BUSY','Stop requires an idle runtime; no work was interrupted')
                                            draining.set(); stop_after=True
                                        return dict(state='stopping' if draining.is_set() else 'running',transport='named-pipe',pid=os.getpid(),inflight=inflight,workers={t:w.status() for t,w in workers.items()})
                                with guard:
                                    require(not draining.is_set() and not stopping.is_set(),'RUNTIME_STOPPING','Broker is stopping')
                                    require(r['target'] in workers,'TARGET_NOT_FOUND','Unknown plugin')
                                    inflight+=1
                                try: return workers[r['target']].call(r)
                                finally:
                                    with guard: inflight-=1
                            if r['target']=='Runtime':
                                rep=reply(r,dispatch)
                            else:
                                wrapped=reply(r,dispatch); rep=wrapped['result'] if wrapped['status']=='success' else wrapped
                            data=json.dumps(rep,ensure_ascii=True,separators=(',',':')).encode('ascii')
                            if len(data)>MAX_FRAME: return
                            conn.send_bytes(data)
                    except (OSError,EOFError,ValueError,Fault): pass
                    finally:
                        if stop_after: stopping.set()
                        with guard: active.discard(threading.current_thread())
                        capacity.release()
                def accept():
                    while not stopping.is_set():
                        try: conn=listener.accept()
                        except (OSError,EOFError,AuthenticationError):
                            if stopping.is_set(): break
                            continue
                        if not capacity.acquire(blocking=False): conn.close(); continue
                        t=threading.Thread(target=handle,args=(conn,),daemon=True)
                        with guard: active.add(t)
                        t.start()
                threading.Thread(target=accept,daemon=True).start()
                print('Cluster Memory named-pipe broker ready',file=sys.stderr,flush=True)
                try: stopping.wait()
                except KeyboardInterrupt: stopping.set()
                # Stop admitting G work, but allow nested MainCore calls while G drains.
                with workers['G'].lock: workers['G'].close()
                with workers['MainCore'].lock: workers['MainCore'].close()
            return {'state':'stopped'}
        finally:
            try: key_path().unlink(missing_ok=True)
            finally:
                lock.seek(0); msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
