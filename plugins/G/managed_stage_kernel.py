"""Shared G fixture stage integrity kernel, not live authority."""
import hashlib,hmac,json
from common import require
from linker.managed_wire import digest,extent
STAGE_LIMIT=256
ACTIVE_LIMIT=16
TTL=120
def seal(key,domain,body):
    return hmac.new(key,b"CM/G/stage/v2:"+domain.encode("ascii")+b":"+digest(body).encode("ascii"),hashlib.sha256).hexdigest()
def open_seal(key,domain,raw,tag):
    body=json.loads(raw)
    require(type(tag) is str and hmac.compare_digest(seal(key,domain,body),tag),"INVALID_PERMIT","Stage seal authentication")
    return body
def blobs(c,rows):
    sizes={}
    for e in rows:
        e=extent(e);h=e["blob"]
        if h not in sizes:
            r=c.execute("SELECT data FROM blobs WHERE id=?",(h,)).fetchone()
            require(r is not None and hashlib.sha256(r[0]).hexdigest()==h,"HASH_MISMATCH","Candidate blob")
            sizes[h]=len(r[0])
        require(e["blob_offset"]+e["length"]<=sizes[h],"OUT_OF_BOUNDS","Candidate blob range")
    return len(sizes)
