"""CLIHelp component: one standard task file."""
from common import call
from ..runtime import CP,VU,TrLog,run,catalog,reg,guidance,capabilities,doctor
def AE(r,p):
    return call('CLIManifest','component.describe',p,r['trace_id'])
def execute(r):return run(r,AE,CP,VU,TrLog)
