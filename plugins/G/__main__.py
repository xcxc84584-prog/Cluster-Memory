import json,importlib
from common import read_req,reply,emit,require
from .runtime import Context,vu
CHAINS={'format.declare':['G1_T001','G1_T002'],'format.list':['G1_T003'],'format.inspect':['G1_T004'],'space.mount':['G2_T001','G2_T002','G2_T003'],'space.probe':['G2_T001','G2_T002'],'space.list':['G2_T004'],'space.inspect':['G2_T005'],'space.unmount':['G2_T006'],'space.test':['G2_T007'],'native.list':['G2_T008'],'native.read':['G2_T009','GDFCS_T001'],'native.create':['G2_T013'],'native.replace':['G2_T014'],'native.delete':['G2_T015'],'native.revision':['G2_T016'],'native.patch':['G2_T017'],'native.range':['G2_T018'],'resource.snapshot':['G2_T011'],'dfcs.poll':['GDFCS_T002'],'dfcs.ack':['GDFCS_T003'],'dfcs.stats':['GDFCS_T004'],'maintenance.tick':['GMAINT_T001'],'maintenance.status':['GMAINT_T002'],'de.snapshot':['GDE_T001']}
def dispatch(r):
    c=Context(r); op=r['operation']; p=r['payload']; c.log('USER',None,operation=op); c.log('EC',None,status='started')
    try:
        from . import owner_storage
        if op in owner_storage.OPS:
            result=owner_storage.execute(c,p)
            c.log('EC',None,status='success');return result
        with c.db:
            for a,l in [('local','raw'),('https','raw'),('s3','raw'),('sqlite','database'),('postgresql','database'),('git','git-tree')]:
                f={'id':'builtin-'+a,'version':'1.0.0','schema_version':1,'adapter':a,'layout':l,'operations':['read']}; c.db.execute('INSERT OR IGNORE INTO formats VALUES(?,?,?)',(f['id'],f['version'],json.dumps(f)))
            require(op in CHAINS,'UNSUPPORTED_OPERATION','Operation not available in prototype')
            for t in CHAINS[op]: p=importlib.import_module('.tasks.'+t,__package__).execute(c,p)
            # Recheck authority after registry changes, before committing.
            # MainCore and G remain separate DBs: not a cross-DB atomic fence.
            if op in ('space.mount','space.unmount'):
                vu(c,p,14 if op=='space.mount' else 4,False)
                c.log('VU_NORMAL',None,phase='precommit',status='success')
        c.log('EC',None,status='success'); return p
    except Exception:
        c.log('EC',None,status='error'); raise
    finally:
        try: c.flush()
        finally: c.db.close()
if __name__=='__main__':
    r=read_req(); emit(reply(r,lambda:dispatch(r)))

