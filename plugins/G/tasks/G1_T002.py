"""One Task, one file."""
import json,sqlite3
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    try: c.db.execute('INSERT INTO formats VALUES(?,?,?)',(p['id'],p['version'],json.dumps(p)))
    except sqlite3.IntegrityError: raise Fault('FORMAT_EXISTS','Format version already exists')
    return {'format':p['id']+'@'+p['version']}
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G1_T002",p,AE,CP,VU,TrLog,4,False)
