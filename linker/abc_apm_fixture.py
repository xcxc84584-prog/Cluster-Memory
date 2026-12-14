"""Trusted offline APM EC composition; production Linker routes stay disabled."""
from plugins.A.tasks.A_T001 import execute as A
from plugins.C.tasks.C_T003 import execute as C
from plugins.C.tasks.C_T004 import execute as R
from plugins.C.tasks.C_T005 import execute as M
from plugins.C.tasks.C_T006 import execute as Q
from plugins.B.tasks.B_T003 import execute as B,parse
from plugins.B.tasks.B_T006 import evaluate,transition,initial
from plugins.F.managed_tree import Tree
from plugins.F.managed_publish_multi import plan
from plugins.F.managed_stage_verify import verify
def normal(permission,required,ceiling):
    return B(dict(general=permission,absolute_rules=[],location_code="11",required_mask=required,ceiling_mask=ceiling))["decision"]
def run(store,actor,session,raw,token,data=b"",source=None,now=100,hook=None,dispatch=None,stage_id=None,final_token=None,compact=True,cache_nodes=True,clock=None):
    d=dispatch or (lambda t,o,p:{"command.normalize":A,"mutation.plan":C,"read.plan":R,"delete.multi.plan":M,"compact.plan":Q}[o](p))
    def apm(rows,length,start,end,required,ceiling,actor,creator):
        if getattr(d,"supports_apm",False):
            return d("B","apm.evaluate",dict(rows=rows,length=length,start=start,end=end,required=required,ceiling=ceiling,actor=actor,creator=creator))["decision"]
        return evaluate(rows,length,start,end,required,ceiling,actor,creator)
    return store.execute(actor,session,raw,token,data,source,now,
        lambda p:d("A","command.normalize",p)["command"],
        lambda p:d("C","mutation.plan",p)["plan"],
        lambda p:d("C","read.plan",p)["plan"],
        lambda p:d("C","delete.multi.plan",p)["plan"],
        Tree,plan,verify,apm,normal,initial,hook,stage_id,final_token,(lambda p:d("C","compact.plan",p)["plan"]) if compact and (dispatch is None or getattr(d,"supports_compact",False)) else None,cache_nodes,clock)
def configure(store,actor,session,raw,token,now=100,clock=None):
    return store.configure(actor,session,raw,token,transition,now,clock)
def fixture_takeover(store,s,f,o,start,end,permission):
    return store.fixture_takeover(s,f,o,start,end,permission,transition)
def fixture_gap(store,s,f,pos,permission):
    return store.fixture_gap(s,f,pos,permission,parse)
