"""Explicit local named-pipe transport. Never silently replay a request."""
import hashlib,json,os
from multiprocessing.connection import Client
from multiprocessing import AuthenticationError
from common import Fault,state_dir,require
MAX_FRAME=2*1024*1024
def endpoint():
    require(os.name=='nt','UNSUPPORTED_PLATFORM','Named Pipe mode requires Windows')
    h=hashlib.sha256(os.path.normcase(str(state_dir())).encode('utf-8')).hexdigest()[:32]
    return '\\\\.\\pipe\\ClusterMemory-'+h
def key_path(): return state_dir()/'runtime'/'transport.key'
def exchange(req):
    try:
        key=key_path().read_bytes()
        require(len(key)==32,'RUNTIME_UNAVAILABLE','Invalid runtime key')
        data=json.dumps(req,ensure_ascii=True,separators=(',',':')).encode('ascii')
        require(len(data)<=MAX_FRAME,'RESOURCE_LIMIT','Request frame too large')
        with Client(endpoint(),family='AF_PIPE',authkey=key) as conn:
            conn.send_bytes(data)
            require(conn.poll(120),'RUNTIME_TIMEOUT','Response timeout; outcome may be unknown; do not automatically replay')
            return json.loads(conn.recv_bytes(MAX_FRAME))
    except Fault: raise
    except (OSError,EOFError,ValueError,AuthenticationError) as e:
        raise Fault('RUNTIME_UNAVAILABLE','Local pipe request failed; no automatic replay') from e
