"""CLI environment key and session cache (trusted OS account)."""
import os,json,hashlib,tempfile
from common import state_dir,call,require,Fault
from security_wire import canonical,mask
def crypto():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return Ed25519PrivateKey
    except ImportError: raise Fault('CRYPTO_REQUIRED','Install cryptography before environment enrollment')
def atomic(path,data,exclusive=False):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if exclusive:
        with path.open('xb') as f: f.write(data)
        return
    fd,name=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(data)
        os.replace(name,path)
    finally:
        if os.path.exists(name): os.unlink(name)
def key(create=False):
    p=state_dir()/'client'/'environment.key'
    K=crypto()
    if create and not p.exists():
        try: atomic(p,K.generate().private_bytes_raw(),True)
        except FileExistsError: pass
    require(p.is_file(),'AUTH_REQUIRED','Run cm auth enroll')
    return K.from_private_bytes(p.read_bytes())
def identity(k):
    public=k.public_key().public_bytes_raw().hex()
    return hashlib.sha256(bytes.fromhex(public)).hexdigest(),public
def enroll():
    k=key(True); eid,pub=identity(k)
    return call('MainCore','auth.enroll',{'environment_id':eid,'public_key':pub})
def open_session(rwxd='1110'):
    mask(rwxd); k=key(); eid,_=identity(k)
    ch=call('MainCore','auth.challenge',{'environment_id':eid,'rwxd':rwxd})
    signed={'environment_id':eid,'challenge':ch['challenge'],'rwxd':rwxd}
    result=call('MainCore','auth.open',dict(signed,signature=k.sign(canonical(signed)).hex()))
    atomic(state_dir()/'client'/'session.json',canonical(result))
    return {k:v for k,v in result.items() if k!='secret'}
def session():
    p=state_dir()/'client'/'session.json'
    require(p.is_file(),'AUTH_REQUIRED','Run cm auth enroll and cm auth open')
    try: return json.loads(p.read_text('utf-8'))
    except (OSError,ValueError): raise Fault('AUTH_REQUIRED','Session cache is invalid')
def status():
    s=session(); return call('MainCore','auth.status',{'session_id':s['session_id']})
def revoke(environment=False):
    s=session()
    return call('MainCore','auth.revoke',{'session_id':s['session_id'],'environment':environment})
