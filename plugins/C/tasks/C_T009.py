"""Managed C calibration Task through MainCore authority."""
from common import call,require
from linker.managed_coordinate import validate
def CP(r):return validate(r["payload"])
def VU(r):require("auth" in r and "delegation" not in r,"AUTH_REQUIRED","Signed C request required")
def AE(r):return call("MainCore","abc.calibrate",{"request":r},r["trace_id"])
def TrLog(r):return r["trace_id"] # durable event is committed by authority
def execute(r):CP(r);VU(r);out=AE(r);TrLog(r);return out
