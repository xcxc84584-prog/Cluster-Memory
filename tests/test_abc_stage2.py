import itertools, unittest
from common import Fault
from plugins.B.tasks import B_T002 as version,B_T003 as perm,B_T004 as ui
from plugins.B.tasks.B_T001 import execute as real_authorize

class ABCStage2(unittest.TestCase):
    def fault(self,code,fn,p):
        with self.assertRaises(Fault) as e: fn(p)
        self.assertEqual(e.exception.code,code)
    def transition(self,action,**kw):
        s=dict(S="s",F="f",V="a"*64,I=0,P=0,valid=True,manifest_id="m0",binding_token="bind")
        return dict(state=s,action=action,expected_V=s["V"],expected_I=s["I"],expected_P=s["P"],**kw)
    def test_version(self):
        p=self.transition("mutation",new_V="b"*64,new_manifest_id="m1",new_valid=True)
        r=version.execute(p); self.assertFalse(r["published"])
        self.assertEqual(r["proposed_state"]["I"],1); self.assertEqual(p["state"]["I"],0)
        self.assertEqual(r["proposed_state"]["P"],0)
    def test_policy_and_noop(self):
        for a in ("policy","no_change"):
            r=version.execute(self.transition(a))["proposed_state"]
            self.assertEqual(r["P"],int(a=="policy")); self.assertEqual(r["I"],0)
    def test_cas(self):
        p=self.transition("no_change"); p["expected_P"]=1
        self.fault("VERSION_CONFLICT",version.execute,p)
    def test_overflow(self):
        p=self.transition("policy");p["state"]["P"]=p["expected_P"]=str((1<<64)-1)
        self.fault("VERSION_OVERFLOW",version.execute,p)
    def test_invalid_resource(self):
        p=self.transition("mutation",new_V="b"*64,new_manifest_id="m1",new_valid=True)
        p["state"]["valid"]=False
        self.fault("RESOURCE_INVALID",version.execute,p)
    def test_new_identity(self):
        p=self.transition("mutation",new_V="a"*64,new_manifest_id="m1",new_valid=True)
        self.fault("VERSION_CONFLICT",version.execute,p)
    def evaluate(self,g,r=15,cap=15,rules=(),code="11"):
        return perm.execute(dict(general=g,absolute_rules=list(rules),location_code=code,required_mask=f"{r:04b}",ceiling_mask=f"{cap:04b}"))
    def test_exhaustive_permission(self):
        for states in itertools.product(range(3),repeat=4):
            a=sum(1<<(3-i) for i,s in enumerate(states) if s==1)
            h=sum(1<<(3-i) for i,s in enumerate(states) if s==2)
            for r in range(16):
                for cap in range(16):
                    x=self.evaluate(perm.canonical(a,h),r,cap)
                    missing=r&~((a|h)&cap)&15; pending=r&h&cap
                    self.assertEqual(x["decision"],"DENIED" if missing else "PENDING" if pending else "ELIGIBLE")
                    self.assertEqual(int(x["missing_mask"],2),missing); self.assertEqual(int(x["pending_mask"],2),pending)
                    self.assertFalse(x["permit_issued"])
    def test_bad_grammar(self):
        for v in ("1100_AUTO","1100_auto+","+","11111_auto","1111"," 0000_allow"):
            self.fault("INVALID_PERMISSION",perm.parse,v)
        self.fault("POLICY_CONFLICT",perm.parse,"1000_auto+1000_allow")
        self.assertEqual(perm.parse("1000_auto+0100_auto"),(12,0))
    def test_overlap(self):
        for rs,expected in [([],"1111_auto"),(["1100_auto","1000_allow"],"1000_allow"),(["1000_auto","0100_auto"],"0000_allow"),(["1111_allow","0000_allow"],"0000_allow")]:
            x=self.evaluate("1111_auto",rules=rs)
            self.assertEqual(x["effective_permission"],expected); self.assertFalse(x["permit_issued"])
    def test_overlap_exhaustive(self):
        states=list(itertools.product(range(3),repeat=4))
        def enc(s):
            return perm.canonical(sum(1<<(3-i) for i,v in enumerate(s) if v==1),sum(1<<(3-i) for i,v in enumerate(s) if v==2))
        # explicit strictness: deny=0, allow=2, auto=1
        rank={0:0,2:1,1:2}
        for a in states:
            for b in states:
                expected=tuple(min(x,y,key=rank.get) for x,y in zip(a,b))
                self.assertEqual(self.evaluate("1111_auto",rules=[enc(a),enc(b)])["effective_permission"],enc(expected))
    def test_scope_code(self):
        self.fault("INVALID_LOCATION_CODE",perm.execute,dict(general="1111_auto",absolute_rules=[],location_code="10",required_mask="1000",ceiling_mask="1111"))
    def test_ui_and_live_denial(self):
        for op in ui.OPERATIONS: self.fault("UI_NOT_IMPLEMENTED",ui.execute,{"operation":op})
        self.fault("AUTHORIZATION_UNAVAILABLE",real_authorize,{"location_code":"11"})
if __name__=="__main__": unittest.main()
