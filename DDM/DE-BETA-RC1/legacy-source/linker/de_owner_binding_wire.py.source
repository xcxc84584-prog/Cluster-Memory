"""Owner binding authorization, separate signature domain from APM grants."""
import re
from common import require
from linker.abc_wire import exact,text_id,revision
from linker.managed_wire import number
DOMAIN=b"CM/DE/owner-binding/1:"
FIELDS=("contract","deployment","key_epoch","action","eid","tecc","plugin","scope",
        "policy_version","S","F","V","I","P","nonce","issued","expires")
def validate(body,signature):
    exact(body,FIELDS)
    require(body["contract"]=="de-owner-binding/1" and body["action"] in ("bind_metadata","register_source"),"INVALID_REQUEST","Owner binding action")
    require(body["plugin"] in ("D","E"),"INVALID_REQUEST","DE plugin")
    for k in ("deployment","scope","S","F"):text_id(body[k])
    for k,n in (("eid",64),("tecc",32),("nonce",32)):
        require(type(body[k]) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",body[k]) is not None,"INVALID_REQUEST","Owner binding identity")
    revision(body["V"])
    for k in ("key_epoch","policy_version","I","P"):
        require((1 if k in ("key_epoch","policy_version") else 0)<=number(body[k])<2**53,"INVALID_REQUEST","Owner binding generation")
    require(type(body["issued"]) is int and type(body["expires"]) is int and
            0<=body["issued"]<body["expires"]<=2**53-1 and body["expires"]-body["issued"]<=30,
            "INVALID_REQUEST","Owner deadline")
    require(type(signature) is str and re.fullmatch("[0-9a-f]{128}",signature) is not None,"INVALID_REQUEST","Owner signature")
