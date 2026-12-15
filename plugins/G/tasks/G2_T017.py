"""Bounded external range patch through the existing signed G mutation path."""
from ..runtime import run,vu,trlog
from ..external_mutation import CP as validate,mutate
def CP(p):return validate(p,"native.patch")
def AE(c,p):return mutate(c,p,"native.patch")
def execute(c,p):return run(c,"G2_T017",p,AE,CP,vu,trlog,4,False)
