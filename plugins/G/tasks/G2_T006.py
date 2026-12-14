"""One Task, one file."""
import json,sqlite3
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    s=load_space(c,p.get('storage_id')); c.db.execute('DELETE FROM spaces WHERE id=?',(s['storage_id'],)); return {'storage_id':s['storage_id'],'state':'unmounted','source_deleted':False}
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T006",p,AE,CP,VU,TrLog,4,False)
