"""CP/VU: host, origin, short-lived single-use bootstrap, bearer session."""
import hmac
import secrets
import time
from common import require
def CP(headers,authority,origin,method):
    require(headers.get_all("Host")==[authority],"ACCESS_DENIED","Invalid Host")
    origins=headers.get_all("Origin") or []
    require((origins==[origin] if method=="POST" else origins in ([],[origin])),"ACCESS_DENIED","Invalid Origin")
    require(headers.get("Sec-Fetch-Site") not in ("cross-site","same-site"),"ACCESS_DENIED","Cross-origin request denied")
class Session:
    def __init__(self,bootstrap_ttl=60,session_ttl=3600):
        self.bootstrap=secrets.token_urlsafe(32)
        self.expires=time.monotonic()+bootstrap_ttl
        self.session_ttl=session_ttl
        self.token=None
        self.session_expires=0
    def exchange(self,value):
        require(type(value) is str and len(value)==43 and self.bootstrap is not None and time.monotonic()<self.expires and hmac.compare_digest(value.encode(),self.bootstrap.encode()),"ACCESS_DENIED","Bootstrap invalid or expired")
        self.bootstrap=None
        self.token=secrets.token_urlsafe(32)
        self.session_expires=time.monotonic()+self.session_ttl
        return {"token":self.token,"expires_in":self.session_ttl}
    def VU(self,headers):
        a=headers.get_all("Authorization") or []
        require(len(a)==1 and self.token is not None and time.monotonic()<self.session_expires and hmac.compare_digest(a[0].encode(),("Bearer "+self.token).encode()),"ACCESS_DENIED","Session invalid or expired")
    def revoke(self):
        self.token=None
        self.session_expires=0
