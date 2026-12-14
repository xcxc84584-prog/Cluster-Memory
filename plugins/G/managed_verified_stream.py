"""G bounded verified segment transport fixture; no network or live permission.
Sink receives individually verified segments, not an atomic full-object result.
"""
import hashlib
from common import require
from linker.abc_wire import revision
MAX_CHUNK=4<<20
MAX_TOTAL=1<<40
def transfer(read,sink,segments,expected_size,expected_sha,checkpoint=lambda:None):
    require(type(expected_size) is int and 0<=expected_size<=MAX_TOTAL,"RESOURCE_LIMIT","Stream size")
    revision(expected_sha);h=hashlib.sha256();done=0;count=0
    for item in segments:
        require(type(item) is dict and set(item)=={"offset","length","sha256"},"INVALID_REQUEST","Segment fields")
        off,n=item["offset"],item["length"];revision(item["sha256"])
        require(type(off) is int and type(n) is int and off==done and 0<n<=MAX_CHUNK and n<=expected_size-done,"OUT_OF_BOUNDS","Stream segment")
        checkpoint();data=read(off,n)
        require(type(data) is bytes and len(data)==n and hashlib.sha256(data).hexdigest()==item["sha256"],"HASH_MISMATCH","Segment integrity")
        h.update(data);checkpoint();sink(off,data)
        done+=n;count+=1
    require(done==expected_size and h.hexdigest()==expected_sha,"HASH_MISMATCH","Final stream integrity")
    checkpoint();return dict(status="COMPLETE",bytes=done,segments=count,sha256=h.hexdigest())
