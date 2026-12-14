"""ABC-05F-A sealed stage fixture tests."""
import copy,hashlib,secrets,tempfile,unittest
from common import Fault
from linker.abc_ec_fixture import prepare,spans
from linker.abc_multi_fixture import prepare as multi_prepare
from plugins.F.managed_publish_multi import plan
from plugins.F.managed_stage_verify import verify
from plugins.G.managed_durable_stage import DurableStage
def sha(b):return hashlib.sha256(b).hexdigest()
class Durable(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.path=t.name
        self.key=secrets.token_bytes(32);self.g=DurableStage(self.path,self.key);self.t=100
        b=b"ABCDEFGH"
        self.a=self.g.edit(dict(S="S",F="F",operation_id="seed",expected=None,p=0,d=0,bytes=len(b),blob=sha(b)),b,plan)["manifest"]
        self.policy()
    def policy(self,who="u"):
        self.g.fixture_set_policy("S","F",who,"s",True,dict(general="1111_auto",ceiling="1111",rules=[],gaps=[]))
    def clock(self):return self.t
    def raw(self,op="UPDATE",p=2,d=2,b=b"xy",id="edit",anchor=None,code="00"):
        a=anchor or self.a;m=self.g.inspect("S","F")
        def x(n):return dict(S="S",F="F",L=1,W=n+1,V=a["V"])
        r=dict(contract_version="abc-command/2",operation_id=id,operation=op,target=dict(kind="coordinate_range",start=x(p),end=x(p+d)),location_code=code,expected_current_revision=m["V"],expected_iteration=m["I"],coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if op in ("INSERT","UPDATE"):r["data_ref"]=dict(id="data",bytes=len(b),sha256=sha(b),encoding="binary")
        return r
    def prep(self,r=None):return prepare(self.g,self.key,"u","s",r or self.raw(),self.clock)
    def seal(self,p,id="stage",b=b"xy",planner=plan,hook=None):return self.g.seal(id,"u","s",p,b,planner,verify,self.clock,hook)
    def auth(self,p,id="stage"):return self.g.authorize(id,"u","s",p,self.clock)
    def send(self,p,t,id="stage",hook=None):return self.g.publish(id,"u","s",p,t,verify,self.clock,hook)
    def status(self,id="stage"):return self.g.stage_status(id,"u","s",self.clock)
    def read(self,m):return self.g.read("S","F",m["V"],0,m["size"],spans)
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def test_seal_reopen_publish_no_planner(self):
        p=self.prep();calls=[]
        def tracked(*a):calls.append(1);return plan(*a)
        b=self.seal(p,planner=tracked);self.assertEqual(calls,[1])
        self.assertEqual(self.g.inspect("S","F")["V"],self.a["V"])
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
        self.g=DurableStage(self.path,self.key)
        self.assertEqual(self.seal(p,planner=tracked),b);self.assertEqual(calls,[1])
        t=self.auth(p);m=self.send(p,t)["manifest"]
        self.assertEqual(self.read(m),b"ABxyEFGH");self.assertEqual(self.read(self.a),b"ABCDEFGH")
        self.assertEqual(self.status()["state"],"COMMITTED")
        self.assertEqual(self.status()["result_v"],m["V"])
        self.fault("STAGE_UNAVAILABLE",self.send,p,t)
        self.fault("STAGE_UNAVAILABLE",self.g.abort,"stage","u","s",self.clock)
    def test_competing_seals(self):
        p=self.prep();a=self.seal(p);ta=self.auth(p)
        q=self.prep(self.raw(id="other",b=b"zz"));b=self.seal(q,"other",b"zz");tb=self.auth(q,"other")
        self.assertNotEqual(a["origin"],b["origin"])
        m=self.send(p,ta)["manifest"];self.assertGreater(m["next_origin"],b["origin"])
        self.fault("VERSION_CONFLICT",self.send,q,tb,"other")
        self.assertEqual(self.status("other")["state"],"SEALED")
    def test_revocation_and_owner(self):
        p=self.prep();self.seal(p);t=self.auth(p)
        self.fault("ACCESS_DENIED",self.g.stage_status,"stage","other","s",self.clock)
        self.policy("other");self.fault("VERSION_CONFLICT",self.send,p,t)
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
    def test_expiry_and_abort(self):
        p=self.prep();self.seal(p);t=self.auth(p);self.t=130
        self.fault("PERMIT_EXPIRED",self.send,p,t)
        self.t=220;self.assertEqual(self.status()["state"],"EXPIRED")
        self.assertEqual(self.g.abort("stage","u","s",self.clock),"EXPIRED")
    def test_candidate_tamper_and_bad_planner(self):
        p=self.prep()
        def bad(port,old,cmd,origin):
            # Keep length but mutate the wrong two bytes.
            return plan(port,old,dict(cmd,p=0),origin)
        self.fault("STAGED_ROOT_MISMATCH",self.seal,p,planner=bad)
        self.seal(p);t=self.auth(p)
        with self.g.db(True) as c:c.execute("UPDATE blobs SET data=? WHERE id=?",(b"zz",sha(b"xy")))
        self.fault("HASH_MISMATCH",self.send,p,t)
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
    def test_stage_token_scope(self):
        p=self.prep();self.seal(p);t=self.auth(p)
        q=self.prep(self.raw(id="other"));self.seal(q,"other")
        self.fault("INVALID_PERMIT",self.send,q,t,"other")
        self.fault("OPERATION_CONFLICT",self.seal,p,"third")
        self.assertEqual(self.g.abort("other","u","s",self.clock),"ABORTED")
    def test_rollback_before_seal_and_commit(self):
        p=self.prep()
        def fail(phase):
            if phase in ("before_seal","before_commit"):raise RuntimeError("injected")
        with self.assertRaises(RuntimeError):self.seal(p,hook=fail)
        self.fault("ACCESS_DENIED",self.status)
        self.seal(p);t=self.auth(p)
        with self.assertRaises(RuntimeError):self.send(p,t,hook=fail)
        self.assertEqual(self.status()["state"],"SEALED")
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
        self.send(p,t)
    def test_multi_and_empty(self):
        p=self.prep(self.raw("INSERT",3,0,b"X",id="insert"));self.seal(p,b=b"X");m=self.send(p,self.auth(p))["manifest"]
        q=multi_prepare(self.g,self.key,"u","s",self.raw("DELETE",0,8,b"",id="multi",code="11"),self.clock)
        self.seal(q,"multi",b"");r=self.send(q,self.auth(q,"multi"),"multi")["manifest"]
        self.assertEqual(self.read(r),b"X")
        z=self.prep(self.raw("DELETE",0,1,b"",id="empty",anchor=r));self.seal(z,"empty",b"")
        v=self.send(z,self.auth(z,"empty"),"empty")["manifest"]
        self.assertEqual(self.read(v),b"");self.assertIsNone(v["root"])
if __name__=="__main__":unittest.main()
