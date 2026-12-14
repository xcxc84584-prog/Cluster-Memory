"""Offline EC orchestration. Only A/B/C calls run in separate workers.
The caller remains trusted and owns fixture key and F/G callbacks.
"""
import uuid
from common import require
from linker.abc_isolated_fixture import call
from linker.abc_ec_fixture import prepare,commit,spans
def dispatcher(trace=None):
    trace=trace or uuid.uuid4().hex
    return lambda t,o,p:call(t,o,p,trace)
def prepare_mutation(store,key,principal,session,raw,clock=None):
    return prepare(store,key,principal,session,raw,clock,dispatcher())
def read(store,principal,session,raw,hook=None):
    d=dispatcher()
    c=d("A","command.normalize",raw)["command"]
    require(c["operation"]=="READ" and c["target"]["kind"]=="coordinate_range","UNSUPPORTED_TARGET","READ range required")
    return store.guarded_read(principal,session,c,lambda p:d("C","read.plan",p)["plan"],lambda p:d("B","footprint.evaluate",p),spans,hook)
