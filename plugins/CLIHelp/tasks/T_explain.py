"""CLIHelp explain: one standard task file."""
from common import call
from ..runtime import CP,VU,TrLog,run,catalog,reg,guidance,capabilities,doctor
def AE(r,p):
    return guidance.explain(p['code'])
def execute(r):return run(r,AE,CP,VU,TrLog)
