"""G-owned helpers; only used inside authorized Task AE."""
import os,sqlite3,subprocess,base64,re,itertools
from pathlib import Path
from common import Fault,require
from . import network_adapters as net
from linker.external_policy_wire import check as external_check

def external_path(c,p):
    policy=c.grant.get("external_rules")
    if policy is not None:
        require(not p.is_file() or p.stat().st_nlink==1,"ACCESS_DENIED","Hard-linked external file unavailable under path policy")
        external_check(policy,p)
    return p

def external_adapter(c,s):
    require(c.grant.get("external_rules") is None or s["adapter"]=="local","ACCESS_DENIED","Nonlocal adapter unavailable under external path policy")
def root_path(c,s):
    try: p=Path(s).resolve(strict=True)
    except OSError: raise Fault('SOURCE_NOT_FOUND','Local source not found')
    require(any(p.is_relative_to(Path(r)) for r in c.policy['roots']),'ACCESS_DENIED','Outside authorized roots'); return p
def resource(c,space,name):
    external_adapter(c,space)
    p=root_path(c,space['source'])
    if p.is_dir():
        require(isinstance(name,str) and name and not Path(name).is_absolute() and not Path(name).drive,'INVALID_RESOURCE','Relative path required'); q=root_path(c,str(p/name)); require(q.is_relative_to(p),'ACCESS_DENIED','Resource escapes mount'); return external_path(c,q)
    require(not name,'INVALID_RESOURCE','Single file mount does not accept a resource'); return external_path(c,p)
def git(c,p,*args):
    try:
        env={k:v for k,v in os.environ.items() if not k.upper().startswith('GIT_')}; env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT='0',GIT_NO_REPLACE_OBJECTS='1',GIT_NO_LAZY_FETCH='1')
        r=subprocess.run(['git','-C',str(p),*args],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=c.policy['timeout'],check=True); return r.stdout
    except Exception: raise Fault('CONNECTION_FAILED','Git operation failed')
def git_repo(c,p):
    require(p.is_dir() and (p/'.git').is_dir() and not (p/'.git').is_symlink() and not (p/'.git/objects/info/alternates').exists(),'INVALID_SOURCE','Use a standard local Git repository without alternates')
    require(root_path(c,str(p/'.git')).is_relative_to(p),'ACCESS_DENIED','Git directory escapes mount'); return p
def probe(c,s):
    external_adapter(c,s)
    a=s['adapter']; src=s['source']
    if a not in ('local','sqlite','git'): return net.probe(c,s)
    p=root_path(c,src); s['source']=str(p)
    if a=='local':
        require(p.is_file() or p.is_dir(),'INVALID_SOURCE','Regular file or directory required')
        return {'kind':'directory' if p.is_dir() else 'file','size':p.stat().st_size if p.is_file() else None}
    if a=='sqlite':
        require(p.is_file(),'INVALID_SOURCE','SQLite file required')
        with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True) as db: db.execute('SELECT name FROM sqlite_master LIMIT 1').fetchall()
        return {'kind':'database'}
    git_repo(c,p)
    commit=s.get('revision') or git(c,p,'rev-parse','--verify','HEAD^{commit}').decode().strip(); require(re.fullmatch(r'[0-9a-f]{40,64}',commit),'INVALID_SOURCE','Invalid commit')
    require(git(c,p,'cat-file','-t',commit).strip()==b'commit','INVALID_SOURCE','Commit unavailable'); s['revision']=commit
    return {'kind':'git-snapshot','revision':commit}
def listing(c,s):
    external_adapter(c,s)
    a=s['adapter']; n=c.policy['max_list']; src=s['source']
    if a=='local':
        p=external_path(c,root_path(c,src))
        if p.is_file(): return [p.name]
        with os.scandir(p) as it:
            if c.grant.get('external_rules') is None:return [e.name for e in itertools.islice(it,n)]
            out=[]
            for e in itertools.islice(it,n):
                try:external_path(c,root_path(c,e.path))
                except Fault:continue
                out.append(e.name)
            return out
    if a=='sqlite':
        with sqlite3.connect(root_path(c,src).as_uri()+'?mode=ro',uri=True) as db: return [x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name LIMIT ?",(n,))]
    if a=='git':
        p=git_repo(c,root_path(c,src)); return [x.decode('utf-8','replace') for x in git(c,p,'ls-tree','-z','--name-only',s['revision']).split(b'\0') if x][:n]
    return net.listing(c,s)
def read(c,s,p):
    external_adapter(c,s)
    a=s['adapter']; name=p.get('resource',''); off=p.get('offset',0); size=p.get('length',4096)
    require(type(off)==int and 0<=off<=2**63-1 and type(size)==int and 0<size<=c.policy['max_read_bytes'],'OUT_OF_BOUNDS','Invalid byte range'); src=s['source']
    if a=='local':
        path=resource(c,s,name); require(path.is_file(),'INVALID_RESOURCE','Regular file required')
        with path.open('rb') as f: f.seek(off); data=f.read(size)
    elif a=='git':
        require(isinstance(name,str) and name and '\x00' not in name and not name.startswith('/'),'INVALID_RESOURCE','Relative Git path required'); repo=git_repo(c,root_path(c,src)); spec=s['revision']+':'+name
        require(git(c,repo,'cat-file','-t',spec).strip()==b'blob','INVALID_RESOURCE','Git blob required'); total=int(git(c,repo,'cat-file','-s',spec)); require(total<=c.policy['buffer_limit'],'RESOURCE_LIMIT','Prototype Git blob exceeds buffer limit'); data=git(c,repo,'cat-file','blob',spec)[off:off+size]
    elif a=='sqlite': raise Fault('UNSUPPORTED_OPERATION','Database byte range read is not supported; list tables instead')
    else: data=net.read(c,s,name,off,size)
    return {'offset':off,'length':len(data),'encoding':'base64','data':base64.b64encode(data).decode('ascii')}
