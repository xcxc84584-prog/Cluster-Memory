"""E private index Task. MainCore owns durable authority transaction."""
import datetime,getpass
from common import call,require,Fault
from linker.de_index_wire import validate
from linker.error_contract import envelope
def CP(r):return validate("E",r["operation"][6:],r["payload"])
def VU(r):require(r["target"]=="E" and "auth" in r and "delegation" not in r,"AUTH_REQUIRED","Signed private index request required")
def AE(r):return call("MainCore","de.index.execute",{"request":r},r["trace_id"])
def TrLog(r,code):
    # Success audit is atomic in MainCore; record failures separately.
    event=dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="ERROR",plugin="E",task_id="E_T003",ec_id=r["operation"],status="error",code=code,account=getpass.getuser(),ip=None,request_id=r["request_id"],trace_id=r["trace_id"])
    try:call("MainCore","log.append",{"events":[event]},r["trace_id"])
    except Fault:pass
def execute(r):
    phase="CP"
    try:
        CP(r);phase="VU";VU(r);phase="AE";return AE(r)
    except Fault as e:
        TrLog(r,e.code)
        if e.detail is not None:raise
        d=envelope(e.code,r);d["location"].update(task="E_T003",phase=phase,precision="task")
        raise Fault(e.code,str(e),d) from e
