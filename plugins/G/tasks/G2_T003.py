"""One Task, one file."""
import json,sqlite3
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    s=dict(p); s['state']='mounted'; s['copied']=False
    try: c.db.execute('INSERT INTO spaces VALUES(?,?)',(s['storage_id'],json.dumps(s)))
    except sqlite3.IntegrityError: raise Fault('SPACE_EXISTS','Storage ID already exists')
    return s
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T003",p,AE,CP,VU,TrLog,4,False)
