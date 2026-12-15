"""Private stdin spool. Only a signed opaque descriptor travels over JSON."""
import hashlib, secrets, os
from contextlib import contextmanager
from common import state_dir, require

BLOCK=4<<20

def copy(source, sink=None, count=None, outer=None):
    h=hashlib.sha256()
    size=0
    while count is None or size<count:
        block=source.read(BLOCK if count is None else min(BLOCK,count-size))
        if not block:break
        h.update(block)
        if outer is not None:outer.update(block)
        if sink is not None:sink.write(block)
        size+=len(block)
    require(count is None or size==count,"REVISION_CHANGED","Unexpected end of input")
    return size,h.hexdigest()

@contextmanager
def stage(source):
    folder=state_dir()/"write-streams"
    folder.mkdir(mode=0o700,exist_ok=True)
    token=secrets.token_hex(32)
    path=folder/token
    fd=os.open(path,os.O_WRONLY|os.O_EXCL|os.O_CREAT,0o600)
    try:
        with os.fdopen(fd,"wb") as out:
            size,digest=copy(source,out)
        yield dict(stream=token,size=size,sha256=digest)
    finally:
        path.unlink(missing_ok=True)
