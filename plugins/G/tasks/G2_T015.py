"""G-owned exact external mutation task."""
from ..runtime import run,vu,trlog
from ..external_mutation import CP as validate,mutate
def CP(p):return validate(p,"native.delete")
def AE(c,p):return mutate(c,p,"native.delete")
def execute(c,p):return run(c,"G2_T015",p,AE,CP,vu,trlog,1,False)
