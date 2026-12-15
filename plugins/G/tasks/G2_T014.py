"""G-owned exact external mutation task."""
from ..runtime import run,vu,trlog
from ..external_mutation import CP as validate,mutate
def CP(p):return validate(p,"native.replace")
def AE(c,p):return mutate(c,p,"native.replace")
def execute(c,p):return run(c,"G2_T014",p,AE,CP,vu,trlog,4,False)
