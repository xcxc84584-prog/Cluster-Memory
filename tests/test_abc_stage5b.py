"""ABC-05B process control and guarded READ tests; isolated fixtures only."""
import hashlib,secrets,tempfile,threading,unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from common import Fault
from linker.abc_ec_isolated import prepare_mutation,read
from linker.abc_ec_fixture import commit
from linker.abc_isolated_fixture import call
from plugins.G.managed_read_guard import ReadGuard
from plugins.F.managed_publish_delta import plan
def sha(b):return hashlib.sha256(b).hexdigest()
class Isolated(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.key=secrets.token_bytes(32)
        self.g=ReadGuard(t.name,self.key);b=b"ABCDEFGH"
        self.a=self.g.edit(dict(S="S",F="F",operation_id="seed",expected=None,p=0,d=0,bytes=len(b),blob=sha(b)),b,plan)["manifest"]
        self.policy()
    def policy(self,general="1111_auto",rules=(),metadata=True):
        return self.g.fixture_set_policy("S","F","u","s",metadata,dict(general=general,ceiling="1111",rules=list(rules),gaps=[]))
    def raw(self,op="READ",p=0,d=8,code="00",anchor=None,current=None,data=b"",id="op"):
        a=anchor or self.a;m=current or self.g.inspect("S","F")
        def x(n):return dict(S="S",F="F",L=1,W=n+1,V=a["V"])
        c=dict(contract_version="abc-command/2",operation_id=id,operation=op,target=dict(kind="coordinate_range",start=x(p),end=x(p+d)),location_code=code,expected_current_revision=m["V"],expected_iteration=m["I"],coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if op in ("INSERT","UPDATE"):c["data_ref"]=dict(id="data",bytes=len(data),sha256=sha(data),encoding="binary")
        return c
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def insert(self):
        r=self.raw("INSERT",3,0,data=b"X",id="insert")
        p=prepare_mutation(self.g,self.key,"u","s",r)
        return commit(self.g,"u","s",p,b"X")["manifest"]
    def test_separate_process_mutation(self):
        m=self.insert()
        r=read(self.g,"u","s",self.raw(anchor=m,current=m,d=9))
        self.assertEqual(r["data"],b"ABCXDEFGH")
        self.assertEqual(r["sha256"],sha(r["data"]))
    def test_disjoint_survivors_read(self):
        m=self.insert()
        self.policy("0000_allow",[dict(origin=1,start=0,end=8,permission="1000_auto")])
        r=read(self.g,"u","s",self.raw(code="11",current=m))
        self.assertEqual(r["ranges"],[[0,3],[4,9]])
        self.assertEqual(r["data"],b"ABCDEFGH")
        self.fault("ACCESS_DENIED",read,self.g,"u","s",self.raw(code="10",current=m))
    def test_read_denied_before_payload(self):
        self.policy("0000_allow")
        with self.g.db(True) as c:c.execute("UPDATE blobs SET data=?",(b"corrupt",))
        self.fault("ACCESS_DENIED",read,self.g,"u","s",self.raw())
        self.policy()
        self.fault("HASH_MISMATCH",read,self.g,"u","s",self.raw())
    def test_read_pending_metadata_stale(self):
        self.policy("1000_allow")
        self.fault("APPROVAL_REQUIRED",read,self.g,"u","s",self.raw())
        self.policy(metadata=False)
        self.fault("ACCESS_DENIED",read,self.g,"u","s",self.raw())
        self.policy()
        self.fault("ACCESS_DENIED",read,self.g,"u","bad",self.raw())
        self.insert()
        self.fault("VERSION_CONFLICT",read,self.g,"u","s",self.raw(current=self.a))
    def test_read_revocation_serialization(self):
        entered=threading.Event();started=threading.Event()
        def hook(_):
            entered.set();self.assertTrue(started.wait(2))
        def revoke():
            self.assertTrue(entered.wait(5));started.set()
            return self.policy("0000_allow")
        with ThreadPoolExecutor(2) as pool:
            a=pool.submit(read,self.g,"u","s",self.raw(),hook);b=pool.submit(revoke)
            self.assertEqual(a.result(timeout=15)["data"],b"ABCDEFGH")
            self.assertEqual(b.result(timeout=15),2)
        self.fault("ACCESS_DENIED",read,self.g,"u","s",self.raw())
    def test_route_and_frame_budget(self):
        self.fault("UNSUPPORTED_OPERATION",call,"B","policy.update",{})
        self.fault("RESOURCE_LIMIT",call,"A","command.normalize",{"x":"a"*(2<<20)})
        self.fault("INVALID_REQUEST",call,"A","command.normalize",{})
    def test_response_correlation(self):
        from types import SimpleNamespace
        response=b'{"protocol":"linker/1","request_id":"wrong","trace_id":"wrong","status":"success","code":"OK","result":{}}'
        with patch("linker.abc_isolated_fixture.subprocess.run",return_value=SimpleNamespace(returncode=0,stdout=response)):
            self.fault("PROTOCOL_ERROR",call,"A","command.normalize",self.raw())
if __name__=="__main__":unittest.main()
