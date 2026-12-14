"""One Task, one file."""
import json,sqlite3
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    f=p.get('format'); require(isinstance(f,dict),'INVALID_FORMAT','Format object required'); valid_id(f.get('id')); valid_id(f.get('version')); require(not f['id'].startswith('builtin-'),'INVALID_FORMAT','Reserved format ID'); require(f.get('schema_version')==1,'INVALID_FORMAT','Unsupported schema')
    a=f.get('adapter'); require(a in ('local','https','s3','sqlite','postgresql','git'),'ADAPTER_REQUIRED','Unknown adapter')
    require(f.get('layout') in ({'local':('raw','text'),'https':('raw','text'),'s3':('raw','text'),'sqlite':('database',),'postgresql':('database',),'git':('git-tree',)}[a]),'INVALID_FORMAT','Incompatible layout')
    require(f.get('operations')==['read'],'INVALID_FORMAT','Only read is supported'); require(set(f)<= {'id','version','schema_version','adapter','layout','operations'},'INVALID_FORMAT','Unknown format property'); return f
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G1_T001",p,AE,CP,VU,TrLog,4,False)
