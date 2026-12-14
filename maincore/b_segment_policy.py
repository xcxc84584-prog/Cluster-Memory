"""Restrictive owner policy over trusted resolved managed origin intervals.
Runs inside the existing managed transaction; MainCore policy-version fence
prevents publication after a concurrent owner replacement. No new grants.
"""
from common import Fault,require
from security_wire import mask
from linker.b_policy_wire import permission
from linker.error_contract import envelope
class Guard:
    def __init__(self,pol,r,s,f):
        self.r=r;self.rules=[x for x in pol.get("b_segment_rules",[]) if (x["S"],x["F"])==(s,f)]
    @property
    def protected(self):return bool(self.rules)
    def fail(self,code,field):
        d=envelope(code,self.r);d["location"].update(component="B",operation="segment.evaluate",task="B_T007",phase="VU",field=field,precision="field")
        raise Fault(code,"Owner segment policy does not authorize the resolved footprint",d)
    def check(self,rows,need,cap):
        if not self.protected:return
        need=mask(need);cap=mask(cap)
        if not rows:self.fail("SEGMENT_NOT_AUTHORIZED","footprint")
        for e in rows:
            start=e["origin_offset"];end=start+e["length"]
            matches=[x for x in self.rules if x["kind"]=="origin" and x["origin"]==e["origin"] and x["start"]<end and x["end"]>start]
            boundaries=sorted({start,end}|{v for x in matches for v in (max(start,x["start"]),min(end,x["end"]))})
            for a,b in zip(boundaries,boundaries[1:]):
                if a==b:continue
                self.evaluate([x for x in matches if x["start"]<=a and b<=x["end"]],need,cap,"footprint.origin")
    def evaluate(self,matches,need,cap,field):
        if not matches:self.fail("SEGMENT_NOT_AUTHORIZED",field)
        automatic=available=cap
        for x in matches:
            a,h=permission(x["permission"]);automatic&=a;available&=a|h
        if available&need!=need:self.fail("SEGMENT_NOT_AUTHORIZED",field)
        if automatic&need!=need:self.fail("APPROVAL_REQUIRED",field)
    def gap(self,m,pos,cap):
        if not self.protected:return
        self.evaluate([x for x in self.rules if x["kind"]=="gap" and x["V"]==m["V"] and x["position"]==pos],4,mask(cap),"footprint.gap")
    def create(self):
        if self.protected:self.fail("SEGMENT_NOT_AUTHORIZED","footprint.create")
