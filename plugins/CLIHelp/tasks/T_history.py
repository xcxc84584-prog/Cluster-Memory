"""CLIHelp history: one standard task file."""
from common import call
from ..runtime import CP,VU,TrLog,run,catalog,reg,guidance,capabilities,doctor
def AE(r,p):
    return catalog(r,lambda c:reg.history(c,p))
def execute(r):return run(r,AE,CP,VU,TrLog)
