"""A normalizes a complete ABC CRUD JSON request."""
from ..runtime import CP,VU,TrLog,run,normalized
TASK="A_T002"
def AE(r,p):return normalized(r,TASK,p)
def execute(r):return run(r,TASK,CP,VU,AE,TrLog)
