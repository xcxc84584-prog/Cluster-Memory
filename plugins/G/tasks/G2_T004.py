"""One Task, one file."""
import json,sqlite3
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p):
    spaces=[json.loads(r[0]) for r in c.db.execute('SELECT data FROM spaces ORDER BY id')]
    if p=={'view':'permission-tree'}:
        from linker.external_policy_wire import describe,masks
        from ..external_mutation import owned
        policies={};budget=32
        for s in spaces:
            if s.get("adapter")!="local":continue
            p=describe(c.grant.get("external_rules"),s["source"])
            if p["status"]=="VERIFIED_POLICY":
                a,h,g=masks(p["permission"])
                if g:
                    p["provenance"]="CONDITIONAL" if s["info"]["kind"]=="directory" else "NOT_CHECKED"
                    if s["info"]["kind"]=="file" and (a|g)&8 and budget:
                        budget-=1
                        try:
                            path=adapters.root_path(c,s["source"])
                            p["provenance"]="VERIFIED" if str(path)==s["source"] and owned(c,path) else "NOT_VERIFIED"
                        except (Fault,OSError):p["provenance"]="NOT_VERIFIED"
            policies[s["storage_id"]]=p
        vu(c,{},8,False)
        return {'spaces':spaces,'external_policy_enabled':c.grant.get('external_rules') is not None,
                'policy_version':c.grant['policy_version'],
                'permissions':policies}
    return {'spaces':spaces}
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T004",p,AE,CP,VU,TrLog,8,False)
