"""Canonical wire encoding; no authorization policy."""
import json,hashlib,hmac,re
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def mac(key,obj): return hmac.new(bytes.fromhex(key),canonical(obj),hashlib.sha256).hexdigest()
def valid_mac(key,obj,tag):
    return isinstance(tag,str) and hmac.compare_digest(mac(key,obj),tag)
def unsigned(req): return {k:v for k,v in req.items() if k!='auth'}
def mask(value):
    if not isinstance(value,str) or not re.fullmatch('[01]{4}',value): raise ValueError('RWXD must be four binary digits')
    return int(value,2)
