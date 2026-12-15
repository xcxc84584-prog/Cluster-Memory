"""CP/VU: host, origin, short-lived single-use bootstrap, bearer session."""
from collections import deque
from math import ceil
import hmac
import secrets
import time
from common import require
def CP(headers,authority,origin,method):
    require(headers.get_all("Host")==[authority],"ACCESS_DENIED","Invalid Host")
    origins=headers.get_all("Origin") or []
    require((origins==[origin] if method=="POST" else origins in ([],[origin])),"ACCESS_DENIED","Invalid Origin")
    require(headers.get("Sec-Fetch-Site") not in ("cross-site","same-site"),"ACCESS_DENIED","Cross-origin request denied")
def unique_object(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,"INVALID_ARGUMENT","Duplicate JSON field")
        result[key]=value
    return result

class Session:
    def __init__(self,bootstrap_ttl=60,session_ttl=3600):
        self.lock=Lock()
        self.csrf=None
        self.bootstrap_ttl=bootstrap_ttl
        self.bootstrap=secrets.token_urlsafe(32)
        self.expires=time.monotonic()+bootstrap_ttl
        self.session_ttl=session_ttl
        self.token=None
        self.session_expires=0
    def issue(self):
        with self.lock:
            self.bootstrap=secrets.token_urlsafe(32)
            self.expires=time.monotonic()+self.bootstrap_ttl
            return self.bootstrap
    def exchange(self,value,cookie=False):
        with self.lock:
            return self._exchange(value,cookie)
    def _exchange(self,value,cookie):
        require(type(value) is str and len(value)==43 and self.bootstrap is not None and time.monotonic()<self.expires and hmac.compare_digest(value.encode(),self.bootstrap.encode()),"ACCESS_DENIED","Bootstrap invalid or expired")
        self.csrf=None
        self.bootstrap=None
        self.token=secrets.token_urlsafe(32)
        self.session_expires=time.monotonic()+self.session_ttl
        if cookie:
            self.csrf=secrets.token_urlsafe(32)
            return {"csrf":self.csrf,"expires_in":self.session_ttl,"_cookie":self.token}
        return {"token":self.token,"expires_in":self.session_ttl}
    def VU(self,headers):
        with self.lock:
            self._verify(headers)
    def _verify(self,headers):
        if self.csrf:
            pairs=[part.strip() for line in headers.get_all("Cookie") or [] for part in line.split(";") if part.strip().startswith("cm_web=")]
            proofs=headers.get_all("X-CM-CSRF") or []
            require(self.token is not None and time.monotonic()<self.session_expires and len(pairs)==1 and len(proofs)==1
                    and hmac.compare_digest(pairs[0].encode(),("cm_web="+self.token).encode())
                    and hmac.compare_digest(proofs[0].encode(),self.csrf.encode()),"ACCESS_DENIED","Invalid session or proof")
            return
        a=headers.get_all("Authorization") or []
        require(len(a)==1 and self.token is not None and time.monotonic()<self.session_expires and hmac.compare_digest(a[0].encode(),("Bearer "+self.token).encode()),"ACCESS_DENIED","Session invalid or expired")
    def browserVU(self,headers):
        with self.lock:
            self._verify(headers)
            require(self.csrf is not None,"ACCESS_DENIED","Cookie session required")
    def mutate(self,headers,action):
        # Serialize browser revocation/bootstrap against dispatch. The core
        # independently checks its own signed session and policy.
        with self.lock:
            self._verify(headers)
            require(self.csrf is not None,"ACCESS_DENIED","Cookie session required for storage administration")
            return action()

    def revoke(self,headers):
        # Verify and revoke under one lock: a stale authenticated request must
        # not revoke a replacement session created by a concurrent bootstrap.
        with self.lock:
            self._verify(headers)
            self.token=None
            self.csrf=None
            self.session_expires=0

from http.server import ThreadingHTTPServer
from threading import BoundedSemaphore, Lock

class GatewayServer(ThreadingHTTPServer):
    daemon_threads=False
    request_queue_size=32

    def __init__(self,*args):
        self.slots=BoundedSemaphore(16)
        self.streams=BoundedSemaphore(4)
        self.lock=Lock()
        self.started=self.last=time.monotonic()
        self.active=self.requests=self.sent=0
        self.credit=120
        self.latencies=deque(maxlen=1024)
        self.completed=self.failed=self.busy=0
        super().__init__(*args)

    def process_request(self,sock,address):
        if not self.slots.acquire(False):
            with self.lock:self.busy+=1
            try:
                sock.settimeout(.1)
                sock.sendall(b"HTTP/1.1 503 Busy\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            finally:
                self.shutdown_request(sock)
            return
        try:
            super().process_request(sock,address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self,*args):
        with self.lock:
            self.active+=1
        try:
            super().process_request_thread(*args)
        finally:
            with self.lock:
                self.active-=1
            self.slots.release()

    def admit(self):
        with self.lock:
            now=time.monotonic()
            self.credit=min(120,self.credit+(now-self.last)*30)
            self.last=now
            self.requests+=1
            require(self.credit>=1,"RATE_LIMIT","Request budget exceeded")
            self.credit-=1

    def observe(self,status,elapsed_ms):
        with self.lock:
            self.latencies.append(elapsed_ms)
            self.completed+=1
            self.failed+=int(status>=400)

    def metrics(self):
        with self.lock:
            samples=list(self.latencies)
            result=dict(active=self.active,requests=self.requests,bytes=self.sent,
                        bytes_per_second=round(self.sent/max(.001,time.monotonic()-self.started)),
                        cpu_seconds=round(time.process_time(),3),completed_api_requests=self.completed,
                        failed_api_requests=self.failed,busy_connections=self.busy,
                        api_error_rate=self.failed/self.completed if self.completed else None)
        samples.sort()
        result.update(latency_samples=len(samples),latency_window_max=1024,
                      **{f"p{p}_ms":round(samples[ceil(len(samples)*p/100)-1],3) if samples else None for p in (50,95,99)})
        return result
