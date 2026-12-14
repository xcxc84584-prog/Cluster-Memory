"""CLIHelp errors: one standard task file."""
from ..runtime import CP,VU,TrLog,run,catalog,guidance
from .. import revision
def AE(r,p):
    return guidance.errors(p)
def execute(r):return run(r,AE,CP,VU,TrLog)
