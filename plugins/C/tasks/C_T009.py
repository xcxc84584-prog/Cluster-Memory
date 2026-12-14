"""Managed C calibration Task through MainCore authority."""
from common import call,require,Fault
import datetime,getpass
from linker.managed_coordinate import validate
def CP(r):return validate(r["payload"])
def VU(r):require("auth" in r and "delegation" not in r,"AUTH_REQUIRED","Signed C request required")
def AE(r):return call("MainCore","abc.calibrate",{"request":r},r["trace_id"])
def TrLog(r,code):
    try:call("MainCore","log.append",{"events":[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="ERROR",plugin="C",task_id="C_T009",ec_id=r["operation"],status="error",code=code,account=getpass.getuser(),ip=None,request_id=r["request_id"],trace_id=r["trace_id"])]},r["trace_id"])
    except Fault:pass
def execute(r):
    try:CP(r);VU(r);return AE(r)
    except Fault as e:TrLog(r,e.code);raise
