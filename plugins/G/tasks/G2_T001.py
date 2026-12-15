"""One Task, one file."""
import json,sqlite3
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    s=dict(p); valid_id(s.get('storage_id')); require(isinstance(s.get('source'),str) and s['source'],'INVALID_SOURCE','Source required'); require(s.get('mode','read-only')=='read-only','ACCESS_DENIED','Prototype is read-only'); require(set(s)<= {'storage_id','source','format','mode','endpoint','auth_ref','region','expected_kind'},'INVALID_REQUEST','Unknown mount property'); ref=s.get('format','auto'); src=s['source']
    if ref=='auto':
        a='https' if src.startswith('https://') else 's3' if src.startswith('s3://') else 'postgresql' if src.startswith('postgresql://') else 'local'; ref='builtin-'+a+'@1.0.0'
    if 'expected_kind' in s: require(s['expected_kind'] in ('file','directory') and ref=='builtin-local@1.0.0','INVALID_SOURCE','Expected kind is local only')
    require('://' not in src or src.startswith(('https://','s3://','postgresql://')),'ADAPTER_REQUIRED','Unsupported storage scheme'); f=load_format(c,ref); s['format']=ref; s['adapter']=f['adapter']; s['mode']='read-only'
    if s['adapter'] in ('s3','postgresql'): valid_id(s.get('auth_ref')); require(s['adapter']!='s3' or isinstance(s.get('endpoint'),str),'INVALID_SOURCE','S3 endpoint required')
    require(s['adapter'] in ('s3','postgresql') or not any(k in s for k in ('endpoint','auth_ref','region')),'INVALID_REQUEST','Unexpected credential or endpoint configuration'); return s
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T001",p,AE,CP,VU,TrLog,8,False)
