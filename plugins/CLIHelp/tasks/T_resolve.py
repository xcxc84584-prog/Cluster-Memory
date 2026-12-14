"""CLIHelp resolve: one standard task file."""
from ..runtime import CP,VU,TrLog,run,catalog,guidance
from .. import revision
def AE(r,p):
    return catalog(r,lambda c:revision.resolve(c,p))
def execute(r):return run(r,AE,CP,VU,TrLog)
