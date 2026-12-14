"""CLIHelp capabilities: one standard task file."""
from common import call
from ..runtime import CP,VU,TrLog,run,catalog,reg,guidance,capabilities,doctor
def AE(r,p):
    return capabilities(r,p)
def execute(r):return run(r,AE,CP,VU,TrLog)
