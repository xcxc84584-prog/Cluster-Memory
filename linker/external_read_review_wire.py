"""Exact one-shot external DD read review contract, no bearer approval tokens."""
import hashlib,stat
from common import require
from security_wire import canonical
from linker.b_policy_wire import hex_value

SCHEMA="b-external-read-review/1"
TTL=120
MAX_PENDING=64

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def identity(info):
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_ino>0,
            "ACCESS_DENIED","Approval requires a single-linked regular file with identifiable metadata")
    return [str(x) for x in (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)]

def direct(p,limit):
    require(type(p) is dict and set(p)<={"storage_id","resource","offset","length","delivery","delivery_id","delay"}
            and type(p.get("storage_id")) is str and 1<=len(p["storage_id"])<=64
            and type(p.get("resource","")) is str and len(p.get("resource",""))<=4096,
            "INVALID_REQUEST","Exact bounded native read parameters required")
    require(p.get("delivery","DD")=="DD" and p.get("delivery_id") is None and p.get("delay",0)==0,
            "APPROVAL_REQUIRED","One-shot approval supports immediate DD reads only")
    off,n=p.get("offset",0),p.get("length",4096)
    require(type(off) is int and 0<=off<=2**63-1 and type(n) is int and 1<=n<=limit,
            "OUT_OF_BOUNDS","Invalid approval byte range")
    return off,n

def owner_body(p,action):
    fields={"contract","action","state_id","expected_policy_version","signature"}
    if action=="decide":fields|={"review_id","digest","decision"}
    require(type(p) is dict and set(p)==fields and p["contract"]==SCHEMA and p["action"]==action,
            "INVALID_REQUEST","Exact signed read review fields required")
    hex_value(p["state_id"],32);hex_value(p["signature"],128)
    require(type(p["expected_policy_version"]) is int and 1<=p["expected_policy_version"]<2**53-1,
            "INVALID_REQUEST","Invalid policy version")
    if action=="decide":
        hex_value(p["review_id"],32);hex_value(p["digest"],64)
        require(p["decision"] in ("approve","deny"),"INVALID_REQUEST","Explicit approve or deny required")
    return {k:v for k,v in p.items() if k!="signature"}
