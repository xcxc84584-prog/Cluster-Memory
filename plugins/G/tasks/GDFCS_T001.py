"""DFCS task; one file per task."""
from ..runtime import run,cp,vu,trlog
from .. import dfcs
def AE(c,p): return dfcs.submit(c,p)
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,'GDFCS_T001',p,AE,CP,VU,TrLog,8,True)
