"""Bounded persistent ABC worker pool. No automatic replay or live authority.
Pool limits apply per role; one request per process, response fully framed.
"""
import queue,subprocess,sys,threading,time
from concurrent.futures import ThreadPoolExecutor,TimeoutError
from common import ROOT,Fault,require,request
from .abc_pool_wire import ROUTES,encode,receive,result
class Slot:
    def __init__(self,role):
        self.role=role;self.p=None;self.executor=ThreadPoolExecutor(max_workers=1)
    def start(self):
        self.p=subprocess.Popen([sys.executable,"-I","-c",
            "import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module('linker.abc_pool_worker',run_name='__main__')",
            str(ROOT),self.role],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    def exchange(self,frame):
        self.p.stdin.write(frame);self.p.stdin.flush();return receive(self.p.stdout)
    def stop(self):
        if self.p is not None:
            p=self.p;self.p=None
            if p.poll() is None:p.kill()
            p.wait(timeout=5)
            p.stdin.close();p.stdout.close()
    def close(self):
        self.stop();self.executor.shutdown(wait=True)
class Pool:
    supports_compact=True
    supports_apm=True
    def __init__(self,workers=2,backlog=4,timeout=10):
        require(type(workers) is int and 1<=workers<=8 and type(backlog) is int and 0<=backlog<=16 and 0<timeout<=30,"INVALID_CONFIG","Pool bounds")
        self.timeout=timeout;self.lock=threading.Lock();self.closed=False
        self.active=0;self.peak=0;self.calls=0;self.starts=0;self.rejected=0;self.failed=0
        self.slots={r:[Slot(r) for _ in range(workers)] for r in ROUTES}
        self.free={r:queue.Queue(workers) for r in ROUTES}
        self.admit={r:threading.BoundedSemaphore(workers+backlog) for r in ROUTES}
        for r,slots in self.slots.items():
            for s in slots:self.free[r].put_nowait(s)
    def __enter__(self):return self
    def __exit__(self,*a):self.close()
    def close(self):
        with self.lock:
            require(self.active==0,"BUSY","Pool has outstanding requests")
            self.closed=True
        for slots in self.slots.values():
            for s in slots:s.close()
    def metrics(self):
        with self.lock:return dict(calls=self.calls,starts=self.starts,rejected=self.rejected,failed=self.failed,peak_outstanding=self.peak)
    def __call__(self,target,op,payload,trace=None):
        require(target in ROUTES and op in ROUTES[target],"UNSUPPORTED_OPERATION","Pool route")
        with self.lock:
            require(not self.closed,"LINKER_UNAVAILABLE","Pool closed")
            if not self.admit[target].acquire(blocking=False):
                self.rejected+=1;raise Fault("RESOURCE_LIMIT","Pool backlog full")
            self.active+=1;self.peak=max(self.peak,self.active);self.calls+=1
        slot=None;deadline=time.monotonic()+self.timeout
        try:
            r=request(target,op,payload,trace);frame=encode(r)
            try:slot=self.free[target].get(timeout=max(0,deadline-time.monotonic()))
            except queue.Empty:raise Fault("LINKER_UNAVAILABLE","Pool queue deadline")
            try:
                if slot.p is None or slot.p.poll() is not None:
                    slot.stop();slot.start()
                    with self.lock:self.starts+=1
                f=slot.executor.submit(slot.exchange,frame)
                try:rep=f.result(timeout=max(0,deadline-time.monotonic()))
                except TimeoutError:
                    # Kill first to unblock pipe IO; discard the response, never replay.
                    slot.p.kill()
                    try:f.result(timeout=5)
                    except Exception:pass
                    raise Fault("LINKER_UNAVAILABLE","Worker deadline")
                out,err=result(r,rep)
            except Exception as e:
                slot.stop()
                with self.lock:self.failed+=1
                if isinstance(e,Fault):raise
                raise Fault("LINKER_UNAVAILABLE","Worker exchange failed") from e
            if err:raise err
            return out
        finally:
            if slot is not None:self.free[target].put_nowait(slot)
            with self.lock:self.active-=1;self.admit[target].release()
