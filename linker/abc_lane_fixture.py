"""Trusted fixture scheduler: FIFO per key, bounded parallel distinct keys.
Queue expiry never starts work; running work is not cancelled or replayed.
"""
from collections import deque
from concurrent.futures import Future
import threading,time
from common import Fault,require
class Sequencer:
    def __init__(self,parallel=4,capacity=32,per_key=8,byte_budget=64<<20):
        require(type(parallel) is int and 1<=parallel<=8 and type(capacity) is int and parallel<=capacity<=64 and type(per_key) is int and 1<=per_key<=capacity and type(byte_budget) is int and 1<<20<=byte_budget<=128<<20,"INVALID_CONFIG","Lane budget")
        self.capacity=capacity;self.per_key=per_key;self.budget=byte_budget
        self.cv=threading.Condition();self.lanes={};self.ready=deque();self.closed=False
        self.pending=0;self.bytes=0;self.active=0;self.peak=0;self.peak_pending=0;self.rejected=0;self.expired=0;self.completed=0
        self.threads=[threading.Thread(target=self._work,name="abc-lane-"+str(i)) for i in range(parallel)]
        for t in self.threads:t.start()
    def submit(self,key,fn,weight=1,queue_ttl=10):
        require(type(weight) is int and 0<weight<=self.budget and 0<queue_ttl<=30,"INVALID_REQUEST","Lane request budget")
        f=Future()
        with self.cv:
            require(not self.closed,"LINKER_UNAVAILABLE","Lane scheduler closed")
            lane=self.lanes.get(key)
            if self.pending>=self.capacity or self.bytes+weight>self.budget or (lane is not None and len(lane)>=self.per_key):
                self.rejected+=1;raise Fault("RESOURCE_LIMIT","Lane capacity")
            if lane is None:lane=deque();self.lanes[key]=lane;self.ready.append(key)
            lane.append((f,fn,weight,time.monotonic()+queue_ttl))
            self.pending+=1;self.bytes+=weight;self.peak_pending=max(self.peak_pending,self.pending);self.cv.notify()
        return f
    def _work(self):
        while True:
            with self.cv:
                while not self.ready:
                    if self.closed and not self.pending:return
                    self.cv.wait()
                key=self.ready.popleft();f,fn,weight,deadline=self.lanes[key][0]
                self.active+=1;self.peak=max(self.peak,self.active)
            try:
                if f.set_running_or_notify_cancel():
                    if time.monotonic()>=deadline:
                        with self.cv:self.expired+=1
                        f.set_exception(Fault("LINKER_UNAVAILABLE","Queue deadline"))
                    else:
                        try:f.set_result(fn())
                        except BaseException as e:f.set_exception(e)
            finally:
                with self.cv:
                    lane=self.lanes[key];lane.popleft()
                    self.pending-=1;self.bytes-=weight;self.active-=1;self.completed+=1
                    if lane:self.ready.append(key)
                    else:del self.lanes[key]
                    self.cv.notify_all()
    def metrics(self):
        with self.cv:return dict(outstanding=self.pending,queued_bytes=self.bytes,active=self.active,peak_active=self.peak,peak_outstanding=self.peak_pending,rejected=self.rejected,expired=self.expired,completed=self.completed)
    def close(self):
        with self.cv:self.closed=True;self.cv.notify_all()
        for t in self.threads:t.join()
    def __enter__(self):return self
    def __exit__(self,*a):self.close()
