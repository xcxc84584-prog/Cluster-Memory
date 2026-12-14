"""Offline permit wire/HMAC primitives. Never use this as live MainCore authority."""
import hmac,hashlib,time,secrets
from common import require
from linker.abc_wire import exact,text_id,revision
from linker.managed_wire import digest,number
DOMAIN=b"CM/ABC/fixture/commit/1:"
def issue(key,claims,now=None):
    require(type(key) is bytes and len(key)>=32,"INVALID_REQUEST","Fixture key length")
    t=int(time.time()) if now is None else now
    body=dict(claims,kind="commit-fixture/1",issued=t,expires=t+30,nonce=secrets.token_hex(16))
    return dict(body=body,mac=hmac.new(key,DOMAIN+digest(body).encode("ascii"),hashlib.sha256).hexdigest())
def verify(key,token,expected,now=None):
    exact(token,("body","mac"));b=token["body"];revision(token["mac"])
    require(type(b) is dict,"INVALID_REQUEST","Permit body")
    require(hmac.compare_digest(token["mac"],hmac.new(key,DOMAIN+digest(b).encode("ascii"),hashlib.sha256).hexdigest()),"INVALID_PERMIT","Permit authentication")
    exact(b,tuple(expected)+("kind","issued","expires","nonce"))
    require(b["kind"]=="commit-fixture/1" and all(b[k]==v for k,v in expected.items()),"INVALID_PERMIT","Permit scope mismatch")
    t=int(time.time()) if now is None else now
    require(type(b["issued"]) is int and type(b["expires"]) is int and b["issued"]<=t<b["expires"] and b["expires"]-b["issued"]==30,"PERMIT_EXPIRED","Permit time")
    text_id(b["nonce"]);return b["nonce"]
