"""Owner-approval/1 wire validation; no authority or storage."""
import re
from common import require
from linker.abc_wire import exact,revision,text_id
from linker.managed_wire import number

DOMAIN=b"CM/APM/owner-approval/1:"
FIELDS=("contract","deployment","key_epoch","S","F","V","I","P","origin","start","end","permission","nonce","issued","expires")

def validate(body,signature):
    exact(body,FIELDS)
    require(body["contract"]=="owner-approval/1","INVALID_REQUEST","Owner contract")
    for k in ("deployment","S","F"):text_id(body[k])
    revision(body["V"])
    for k in ("key_epoch","I","P","origin","start","end"):
        number(body[k])
    require(0<number(body["key_epoch"]) and 0<number(body["origin"])<=2**53-1
            and 0<=number(body["start"])<number(body["end"])<=1<<20,
            "OUT_OF_BOUNDS","Owner approval range")
    require(body["permission"] in ("1000_auto","0000_auto"),
            "ACCESS_DENIED","Owner read/deny only")
    require(type(body["nonce"]) is str and re.fullmatch("[0-9a-f]{32}",body["nonce"]) is not None,
            "INVALID_REQUEST","Owner nonce")
    require(type(body["issued"]) is int and type(body["expires"]) is int
            and 0<=body["issued"]<body["expires"]<=2**53-1
            and body["expires"]-body["issued"]<=30,"INVALID_REQUEST","Owner deadline")
    require(type(signature) is str and re.fullmatch("[0-9a-f]{128}",signature) is not None,
            "INVALID_REQUEST","Owner signature")

GAP_DOMAIN=b"CM/APM/owner-gap/1:"
GAP_FIELDS=("contract","deployment","key_epoch","S","F","V","I","P","position","permission","nonce","issued","expires")

def validate_gap(body,signature):
    exact(body,GAP_FIELDS)
    require(body["contract"]=="owner-gap/1","INVALID_REQUEST","Owner gap contract")
    for k in ("deployment","S","F"):text_id(body[k])
    revision(body["V"])
    for k in ("key_epoch","I","P","position"):number(body[k])
    require(0<number(body["key_epoch"]) and 0<=number(body["position"])<=1<<20,
            "OUT_OF_BOUNDS","Owner gap position")
    require(body["permission"] in ("0100_auto","0000_auto"),"ACCESS_DENIED","Owner gap write/deny only")
    require(type(body["nonce"]) is str and re.fullmatch("[0-9a-f]{32}",body["nonce"]) is not None,
            "INVALID_REQUEST","Owner nonce")
    require(type(body["issued"]) is int and type(body["expires"]) is int
            and 0<=body["issued"]<body["expires"]<=2**53-1
            and body["expires"]-body["issued"]<=30,"INVALID_REQUEST","Owner deadline")
    require(type(signature) is str and re.fullmatch("[0-9a-f]{128}",signature) is not None,
            "INVALID_REQUEST","Owner signature")
