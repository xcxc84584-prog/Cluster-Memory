"""ABC-05C fixture multi-survivor DELETE and resource generation P."""
import copy,hashlib,secrets,tempfile,unittest
from common import Fault
from linker.abc_multi_fixture import prepare,commit
from linker.abc_ec_isolated import prepare_mutation
from linker.abc_ec_fixture import commit as single_commit,spans
from plugins.F.managed_publish_delta import plan as single_plan
from plugins.F.managed_publish_multi import plan as multi_plan
from plugins.G.managed_policy_epoch import EpochGuard
def sha(b):return hashlib.sha256(b).hexdigest()
class Multi(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=t.name;self.key=secrets.token_bytes(32)
        self.g=EpochGuard(t.name,self.key);b=b"ABCDEFGH"
        self.a=self.g.edit(dict(S="S",F="F",operation_id="seed",expected=None,p=0,d=0,bytes=len(b),blob=sha(b)),b,single_plan)["manifest"]
        self.policy()
    def policy(self,general="1111_auto",rules=(),u="u"):
        return self.g.fixture_set_policy("S","F",u,"s",True,dict(general=general,ceiling="1111",rules=list(rules),gaps=[]))
    def raw(self,op,p,d,code,anchor=None,id="delete",data=b""):
        a=anchor or self.a;m=self.g.inspect("S","F")
        def x(n):return dict(S="S",F="F",L=1,W=n+1,V=a["V"])
        r=dict(contract_version="abc-command/2",operation_id=id,operation=op,target=dict(kind="coordinate_range",start=x(p),end=x(p+d)),location_code=code,expected_current_revision=m["V"],expected_iteration=m["I"],coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if op in ("INSERT","UPDATE"):r["data_ref"]=dict(id="data",bytes=len(data),sha256=sha(data),encoding="binary")
        return r
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def insert(self):
        raw=self.raw("INSERT",3,0,"00",id="insert",data=b"X")
        return single_commit(self.g,"u","s",prepare_mutation(self.g,self.key,"u","s",raw),b"X")["manifest"]
    def prep(self,p=1,d=5,id="delete"):
        return prepare(self.g,self.key,"u","s",self.raw("DELETE",p,d,"11",id=id))
    def send(self,p,hook=None):return commit(self.g,"u","s",p,hook=hook)
    def read(self,m):return self.g.read("S","F",m["V"],0,m["size"],spans)
    def test_multisurvivor_delete(self):
        m=self.insert()
        self.policy("0000_allow",[dict(origin=1,start=0,end=8,permission="0001_auto")])
        p=self.prep();self.assertEqual(p["plan"]["edit"]["ranges"],[[1,3],[4,7]])
        r=self.send(p)["manifest"]
        self.assertEqual(self.read(r),b"AXGH")
        self.assertEqual(r["I"],m["I"]+1);self.assertEqual(r["P"],2)
        self.assertEqual(self.read(m),b"ABCXDEFGH")
        self.fault("REPLAY",self.send,p)
    def test_denied_fragment(self):
        self.insert();self.policy("0000_allow",[dict(origin=1,start=1,end=3,permission="0001_auto")])
        self.fault("ACCESS_DENIED",self.prep)
        self.assertEqual(self.g.status("delete")["status"],"UNKNOWN")
    def test_tamper_and_wrong_planner(self):
        self.insert();p=self.prep();q=copy.deepcopy(p);q["plan"]["edit"]["ranges"]=[[1,6]]
        self.fault("INVALID_PERMIT",self.send,q)
        self.fault("UNSUPPORTED_OPERATION",self.g.edit,p["plan"]["edit"],b"",single_plan)
        self.assertEqual(self.g.status("delete")["status"],"UNKNOWN")
        self.send(p)
    def test_atomic_rollback(self):
        m=self.insert();p=self.prep()
        def fail(phase):
            if phase=="before_commit":raise RuntimeError("injected")
        with self.assertRaises(RuntimeError):self.send(p,fail)
        self.assertEqual(self.g.inspect("S","F")["V"],m["V"])
        self.assertEqual(self.read(m),b"ABCXDEFGH")
        self.assertEqual(self.g.status("delete")["status"],"UNKNOWN")
        self.send(p)
    def test_resource_epoch_and_history(self):
        before=self.g.inspect("S","F");self.assertEqual(before["P"],1)
        self.assertEqual(before["V"],self.a["V"]);self.assertEqual(before["I"],self.a["I"])
        self.assertEqual(self.g.inspect("S","F",self.a["V"]),self.a)
        self.policy(u="other");after=self.g.inspect("S","F")
        self.assertEqual(after["P"],2);self.assertEqual(after["root"],before["root"])
        self.g=EpochGuard(self.root,self.key);self.assertEqual(self.g.inspect("S","F"),after)
    def test_other_actor_policy_invalidates_permit(self):
        self.insert();p=self.prep();self.policy(u="other")
        self.fault("VERSION_CONFLICT",self.send,p)
        self.assertEqual(self.g.status("delete")["status"],"UNKNOWN")
        self.send(self.prep())
    def test_same_actor_revocation(self):
        self.insert();p=self.prep();self.policy("0000_allow")
        self.fault("INVALID_PERMIT",self.send,p);self.fault("ACCESS_DENIED",self.prep)
    def test_geometry_reject(self):
        self.insert();p=self.prep()["plan"]["edit"]
        for rr in ([[1,4],[3,5]],[[3,5],[1,3]],[[1,100]],[]):
            q=dict(p,ranges=rr)
            with self.assertRaises(Fault):self.g.edit(q,b"",multi_plan)
        self.assertEqual(self.g.status("delete")["status"],"UNKNOWN")
if __name__=="__main__":unittest.main()
