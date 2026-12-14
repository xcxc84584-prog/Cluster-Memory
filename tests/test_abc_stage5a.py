"""ABC-05A offline authorization EC. Never uses production credentials."""
import copy,hashlib,secrets,tempfile,threading,unittest
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.abc_ec_fixture import prepare,commit,spans
from plugins.G.managed_guarded import Guarded
from plugins.F.managed_publish_delta import plan as publish
def sha(b):return hashlib.sha256(b).hexdigest()
def policy(general="1111_auto",ceiling="1111",rules=(),gaps=()):
    return dict(general=general,ceiling=ceiling,rules=list(rules),gaps=list(gaps))
def rule(o,a,b,p):return dict(origin=o,start=a,end=b,permission=p)
class EC(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.key=secrets.token_bytes(32);self.g=Guarded(tmp.name,self.key);self.t=100
        # Explicit test seed bypasses the offline guarded path; not a live route.
        b=b"ABCDEFGH"
        self.a=self.g.edit(dict(S="S",F="F",operation_id="seed",expected=None,p=0,d=0,bytes=len(b),blob=sha(b)),b,publish)["manifest"]
        self.setpolicy()
    def setpolicy(self,q=None,metadata=True,principal="u",session="s"):
        return self.g.fixture_set_policy("S","F",principal,session,metadata,q or policy())
    def clock(self):return self.t
    def raw(self,op="UPDATE",p=2,d=2,data=b"xy",code="00",anchor=None,current=None,id="edit"):
        a=anchor or self.a;m=current or self.g.inspect("S","F")
        def x(w):return dict(S="S",F="F",L=1,W=w+1,V=a["V"])
        r=dict(contract_version="abc-command/2",operation_id=id,operation=op,target=dict(kind="coordinate_range",start=x(p),end=x(p+d)),
               location_code=code,expected_current_revision=m["V"],expected_iteration=m["I"],coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if op in ("UPDATE","INSERT"):r["data_ref"]=dict(id="fixture-data",bytes=len(data),sha256=sha(data),encoding="binary")
        return r
    def prep(self,r=None,principal="u",session="s"):return prepare(self.g,self.key,principal,session,r or self.raw(),self.clock)
    def send(self,p,data=b"xy",principal="u",session="s",hook=None):return commit(self.g,principal,session,p,data,self.clock,hook)
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def read(self,m):return self.g.read("S","F",m["V"],0,m["size"],spans)
    def test_ec_update_and_history(self):
        p=self.prep();r=self.send(p)["manifest"]
        self.assertEqual(self.read(r),b"ABxyEFGH");self.assertEqual(self.read(self.a),b"ABCDEFGH")
        self.assertEqual(self.g.status("edit")["manifest"],r)
        self.fault("REPLAY",self.send,p)
    def test_metadata_and_session(self):
        self.fault("ACCESS_DENIED",self.prep,principal="unknown")
        self.setpolicy(metadata=False);self.fault("ACCESS_DENIED",self.prep)
        self.setpolicy();p=self.prep();self.setpolicy(principal="other",session="s")
        self.fault("INVALID_PERMIT",self.send,p,principal="other")
    def test_tamper_and_payload(self):
        p=self.prep()
        for field in ("command_digest","location_code"):
            q=copy.deepcopy(p);q["plan"][field]="x"
            self.fault("INVALID_PERMIT",self.send,q)
        q=copy.deepcopy(p);q["plan"]["edit"]["p"]=1
        self.fault("INVALID_PERMIT",self.send,q)
        q=copy.deepcopy(p);q["footprint"]["spans"][0]["end"]+=1
        self.fault("INVALID_PERMIT",self.send,q)
        q=copy.deepcopy(p);q["permit"]["body"]["expires"]+=100
        self.fault("INVALID_PERMIT",self.send,q)
        self.fault("HASH_MISMATCH",self.send,p,b"zz")
        self.assertEqual(self.g.inspect("S","F"),self.a)
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
        self.send(p)
    def test_expiration_at_publish(self):
        p=self.prep()
        def hook(phase):
            if phase=="before_commit":self.t=130
        self.fault("PERMIT_EXPIRED",self.send,p,hook=hook)
        self.assertEqual(self.g.inspect("S","F"),self.a)
        self.assertEqual(self.g.status("edit")["status"],"UNKNOWN")
        with self.g.db() as c:self.assertEqual(c.execute("SELECT count(*) FROM fixture_nonce").fetchone()[0],0)
    def test_policy_revoke_before_commit(self):
        p=self.prep();self.setpolicy(policy("0000_allow"))
        self.fault("INVALID_PERMIT",self.send,p)
        self.fault("ACCESS_DENIED",self.prep)
        self.assertEqual(self.g.inspect("S","F"),self.a)
    def test_policy_serialized_after_commit(self):
        p=self.prep();entered=threading.Event();started=threading.Event()
        def hook(phase):
            if phase=="before_commit":
                entered.set();self.assertTrue(started.wait(1))
        def revoke():
            self.assertTrue(entered.wait(2));started.set()
            return self.setpolicy(policy("0000_allow"))
        with ThreadPoolExecutor(2) as pool:
            a=pool.submit(self.send,p,hook=hook);b=pool.submit(revoke)
            r=a.result(timeout=5)["manifest"];self.assertEqual(b.result(timeout=5),2)
        self.assertEqual(self.read(r),b"ABxyEFGH")
        self.fault("ACCESS_DENIED",self.prep,self.raw(id="later",anchor=r,current=r))
    def test_gap_explicit_no_inheritance(self):
        self.setpolicy(policy("0000_allow",rules=[rule(1,0,8,"1111_auto")]))
        self.fault("ACCESS_DENIED",self.prep)
        self.setpolicy(policy("0000_allow",rules=[rule(1,0,8,"1111_auto")],
                              gaps=[dict(V=self.a["V"],position=2,permission="0100_auto")]))
        self.send(self.prep())
    def test_overlap_and_approval(self):
        self.setpolicy(policy(rules=[rule(1,0,8,"1111_auto"),rule(1,3,4,"0000_allow")]))
        self.fault("ACCESS_DENIED",self.prep)
        self.setpolicy(policy("1100_auto+0001_allow"))
        self.fault("APPROVAL_REQUIRED",self.prep)
        self.setpolicy(policy(ceiling="1100"))
        self.fault("ACCESS_DENIED",self.prep)
    def test_historical_envelope_new_origin_denied(self):
        r=self.raw("INSERT",3,0,b"X",id="insert");m=self.send(self.prep(r),b"X")["manifest"]
        self.setpolicy(policy("0000_allow",rules=[rule(1,0,8,"1111_auto")]))
        raw=self.raw("DELETE",2,3,b"",code="10",anchor=self.a,current=m,id="delete")
        self.fault("ACCESS_DENIED",self.prep,raw)
        raw["location_code"]="11";self.fault("UNSUPPORTED_TARGET",self.prep,raw)
        self.setpolicy()
        raw["location_code"]="10";r=self.send(self.prep(raw),b"")["manifest"]
        self.assertEqual(self.read(r),b"ABFGH")
    def test_precise_surviving_contiguous(self):
        m=self.send(self.prep(self.raw("INSERT",0,0,b"X",id="insert")),b"X")["manifest"]
        self.setpolicy(policy("0000_allow",rules=[rule(1,2,4,"0001_auto")]))
        raw=self.raw("DELETE",2,2,b"",code="11",anchor=self.a,current=m,id="delete")
        r=self.send(self.prep(raw),b"")["manifest"];self.assertEqual(self.read(r),b"XABEFGH")
    def test_stale_plan(self):
        p=self.prep();r=self.raw("INSERT",0,0,b"X",id="other")
        self.send(self.prep(r),b"X")
        self.fault("VERSION_CONFLICT",self.send,p)
if __name__=="__main__":unittest.main()
