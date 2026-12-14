"""ABC-05E root binding regression, isolated fixture only."""
import copy,hashlib,secrets,tempfile,unittest
from common import Fault
from linker.abc_ec_fixture import prepare,spans
from linker.abc_multi_fixture import prepare as prepare_multi
from linker.abc_root_preview_fixture import stage,commit
from plugins.G.managed_policy_epoch import EpochGuard
from plugins.F.managed_publish_multi import plan
def sha(b):return hashlib.sha256(b).hexdigest()
class RootPreview(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.g=EpochGuard(tmp.name,secrets.token_bytes(32));self.key=self.g._fixture_key;self.t=100
        b=b"ABCDEFGH";self.a=self.g.edit(dict(S="S",F="F",operation_id="seed",expected=None,p=0,d=0,bytes=len(b),blob=sha(b)),b,plan)["manifest"]
        self.policy()
    def policy(self):
        self.g.fixture_set_policy("S","F","u","s",True,dict(general="1111_auto",ceiling="1111",rules=[],gaps=[]))
    def clock(self):return self.t
    def raw(self,op="UPDATE",p=2,d=2,b=b"xy",anchor=None,id="edit",code="00"):
        a=anchor or self.a;m=self.g.inspect("S","F")
        def x(n):return dict(S="S",F="F",L=1,W=n+1,V=a["V"])
        r=dict(contract_version="abc-command/2",operation_id=id,operation=op,target=dict(kind="coordinate_range",start=x(p),end=x(p+d)),location_code=code,expected_current_revision=m["V"],expected_iteration=m["I"],coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if op in ("INSERT","UPDATE"):r["data_ref"]=dict(id="data",bytes=len(b),sha256=sha(b),encoding="binary")
        return r
    def prep(self,r=None):return prepare(self.g,self.key,"u","s",r or self.raw(),self.clock)
    def preview(self,p,b=b"xy"):return stage(self.g,self.key,"u","s",p,b,self.clock)
    def send(self,p,s,b=b"xy",**kw):return commit(self.g,self.key,"u","s",p,s,b,self.clock,**kw)
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def counts(self):
        with self.g.db() as c:return tuple(c.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in ("nodes","blobs","versions","head","receipts","fixture_nonce"))
    def read(self,m):return self.g.read("S","F",m["V"],0,m["size"],spans)
    def test_preview_rolls_back_all_tables(self):
        p=self.prep();before=self.counts();s=self.preview(p)
        self.assertEqual(self.counts(),before)
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
        self.assertEqual(self.preview(p)["root"],s["root"])
        r=self.send(p,s)["manifest"]
        for k in ("root","index","size","leaves"):self.assertEqual(r[k],s["root"][k])
        self.assertEqual(self.read(r),b"ABxyEFGH")
        self.assertEqual(self.read(self.a),b"ABCDEFGH")
        self.fault("REPLAY",self.send,p,s)
    def test_root_tamper(self):
        p=self.prep();s=self.preview(p);q=copy.deepcopy(s);q["root"]["size"]+=1
        self.fault("INVALID_PERMIT",self.send,p,q)
        self.fault("HASH_MISMATCH",self.send,p,s,b"zz")
        self.send(p,s)
    def test_planner_mismatch_rolls_back(self):
        p=self.prep();s=self.preview(p);before=self.counts()
        def altered(port,old,cmd,origin):
            r=plan(port,old,cmd,origin);return dict(r,index="0"*64)
        self.fault("STAGED_ROOT_MISMATCH",self.send,p,s,planner=altered)
        self.assertEqual(self.counts(),before);self.send(p,s)
    def test_revoked_after_preview(self):
        p=self.prep();s=self.preview(p);self.policy()
        self.fault("INVALID_PERMIT",self.send,p,s)
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
    def test_expiry_before_publish(self):
        p=self.prep();s=self.preview(p);before=self.counts()
        def hook(phase):
            if phase=="before_commit":self.t=130
        self.fault("PERMIT_EXPIRED",self.send,p,s,hook=hook)
        self.assertEqual(self.counts(),before)
    def test_other_permit_binding(self):
        p=self.prep();s=self.preview(p)
        q=self.prep(self.raw(id="other"))
        self.fault("INVALID_PERMIT",self.send,q,s)
    def test_multi_delete_preview(self):
        p=self.prep(self.raw("INSERT",3,0,b"X",id="insert"));s=self.preview(p,b"X");self.send(p,s,b"X")
        q=prepare_multi(self.g,self.key,"u","s",self.raw("DELETE",1,5,b"",id="multi",code="11"),self.clock)
        self.assertEqual(q["plan"]["edit"]["ranges"],[[1,3],[4,7]])
        s=self.preview(q,b"");r=self.send(q,s,b"")["manifest"]
        self.assertEqual(self.read(r),b"AXGH")
if __name__=="__main__":unittest.main()
