"""Independent Linker worker, no business-command execution."""
import importlib
from common import require,read_req,reply,emit
from .runtime import KEYS
def dispatch(r):
    require(r["operation"] in KEYS,"UNSUPPORTED_OPERATION","Unknown CLIHelp operation")
    return importlib.import_module(".tasks.T_"+r["operation"],__package__).execute(r)
if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
