"""One Task, one file."""
import json,sqlite3
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    s=load_space(c,p.get('storage_id')); adapters.external_adapter(c,s)
    if s['adapter']=='local':adapters.external_path(c,adapters.root_path(c,s['source']))
    return {'info':adapters.probe(c,s)}
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T007",p,AE,CP,VU,TrLog,10,False)
