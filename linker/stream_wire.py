"""Bounded binary framing shared by CLI and stream Linker."""
import json,struct
MAX_CHUNK=4*1024*1024
MAX_META=65536
def read_exact(f,n):
    b=bytearray(n); v=memoryview(b); pos=0
    while pos<n:
        k=f.readinto(v[pos:])
        if not k: raise EOFError('Truncated stream')
        pos+=k
    return b
def frame(f,kind,data):
    if len(data)>(MAX_CHUNK if kind==b'D' else MAX_META): raise ValueError('Frame too large')
    f.write(struct.pack('!cI',kind,len(data))); f.write(data); f.flush()
def meta(f,kind,value): frame(f,kind,json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii'))
def receive(f):
    k,n=struct.unpack('!cI',read_exact(f,5))
    if k not in (b'H',b'D',b'T',b'E') or n>(MAX_CHUNK if k==b'D' else MAX_META): raise ValueError('Invalid frame')
    return k,read_exact(f,n)
