"""G-owned exact external mutation task."""
from ..runtime import run,vu,trlog
from ..external_mutation import CP as validate,mutate
def CP(p):return validate(p,"native.create")
def AE(c,p):return mutate(c,p,"native.create")
def execute(c,p):return run(c,"G2_T013",p,AE,CP,vu,trlog,4,False)
