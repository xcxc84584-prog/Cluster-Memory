"""One Task, one file."""
import json,sqlite3,secrets,os
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    s=dict(p); expected=s.pop('expected_kind',None)
    if expected is not None:
        require(s['info']['kind']==expected,'INVALID_SOURCE','Source type differs from requested mount type')
        for row in c.db.execute('SELECT data FROM spaces'):
            other=json.loads(row[0])
            require(other.get('adapter')!='local' or os.path.normcase(other['source'])!=os.path.normcase(s['source']),
                    'SPACE_EXISTS','Local source already registered')
    s['state']='mounted'; s['copied']=False
    s['mount_generation']=secrets.token_hex(16)
    try: c.db.execute('INSERT INTO spaces VALUES(?,?)',(s['storage_id'],json.dumps(s)))
    except sqlite3.IntegrityError: raise Fault('SPACE_EXISTS','Storage ID already exists')
    return s
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T003",p,AE,CP,VU,TrLog,4,False)
