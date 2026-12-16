"""One Task, one file."""
import json,sqlite3,hashlib,re
from security_wire import canonical
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    if set(p)=={'entries'}:
        entries=p['entries']
        require(type(entries) is list and 1<=len(entries)<=64,'INVALID_REQUEST','Batch requires 1 to 64 registrations')
        ids=[]
        for item in entries:
            require(type(item) is dict and set(item)=={'storage_id','snapshot'},'INVALID_REQUEST','Invalid registration selector')
            identifier=valid_id(item['storage_id'])
            require(identifier not in ids and type(item['snapshot']) is str and re.fullmatch('[a-f0-9]{64}',item['snapshot']),
                    'INVALID_REQUEST','Invalid or duplicate registration selector')
            s=load_space(c,identifier)
            require(not s.get('owner_reviewed') or c.r['operation']=='space.owner.unmount','ACCESS_DENIED','Owner review required to remove this registration')
            require(hashlib.sha256(canonical(s)).hexdigest()==item['snapshot'],'VERSION_CONFLICT','Registration changed; refresh the tree')
            ids.append(identifier)
        c.db.executemany('DELETE FROM spaces WHERE id=?',((i,) for i in ids))
        return {'storage_ids':ids,'state':'unmounted','source_deleted':False}
    require(set(p)=={'storage_id'},'INVALID_REQUEST','Invalid unmount fields')
    s=load_space(c,p.get('storage_id')); require(not s.get('owner_reviewed') or c.r['operation']=='space.owner.unmount','ACCESS_DENIED','Owner review required to remove this registration'); c.db.execute('DELETE FROM spaces WHERE id=?',(s['storage_id'],)); return {'storage_id':s['storage_id'],'state':'unmounted','source_deleted':False}
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T006",p,AE,CP,VU,TrLog,4,False)

