"""Sixth integration fixture: snapshots, revocation, geometry and process tickets."""
import hashlib,json,secrets,tempfile,threading,time,statistics,subprocess,sys,unittest
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.abc_snapshot_pipeline import SnapshotStore,Pipeline,PipelineRuntime
from linker.abc_global_gate import Gate
from linker.abc_fast_channel import FastChannel
from linker.abc_pool_fixture import Pool
from linker.abc_apm_fixture import run,fixture_takeover
from plugins.A.tasks.A_T001 import execute as A
from plugins.C.tasks.C_T004 import execute as C
from plugins.C.tasks.C_T006 import execute as Q
from plugins.B.tasks.B_T006 import evaluate
from plugins.F.managed_tree import Tree
class SnapshotTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=t.name
        self.key=secrets.token_bytes(32);self.g=SnapshotStore(self.root,self.key)
        self.i=0;self.t=100
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def seed(self,f="F",b=b"ABCDEFGH"):
        self.g.fixture_session("S",f,"a","s","1111",True)
        raw=dict(contract_version="abc-command/2",operation_id="seed-"+f,operation="CREATE",target=dict(kind="filename",storage="S",name=f,scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",data_ref=dict(id="d",bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),encoding="binary"))
        return run(self.g,"a","s",raw,self.g.fixture_request("a","s",raw,100),b,self.g.fixture_source("a","s",raw,b,"generated",100))["manifest"]
    def raw(self,m,op="READ",p=0,n=4,data=b"",anchor=None,code="00"):
        self.i+=1;a=anchor or m
        def x(k):return dict(S=m["S"],F=m["F"],L=1,W=k+1,V=a["V"])
        r=dict(contract_version="abc-command/2",operation_id="op-"+str(self.i),operation=op,target=dict(kind="coordinate_range",start=x(p),end=x(p+n)),location_code=code,coordinate_version="byte-gap/fixture",binding_token="binary/fixture",expected_current_revision=m["V"],expected_iteration=m["I"])
        if data:r["data_ref"]=dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary")
        return r
    def snap(self,r,token=None,hook=None,g=None):
        g=g or self.g
        return g.snapshot_read("a","s",r,token or g.fixture_request("a","s",r,100),lambda:self.t,lambda p:A(p)["command"],lambda p:C(p)["plan"],lambda p:Q(p)["plan"],Tree,evaluate,hook=hook)
    def send(self,ch,r,b=b""):
        return ch.submit("a","s",r,self.g.fixture_request("a","s",r,100),b,self.g.fixture_source("a","s",r,b,"generated",100) if b else None)
    def test_independent_snapshots_overlap(self):
        m=self.seed();r=[self.raw(m),self.raw(m)]
        barrier=threading.Barrier(2)
        def hook(phase):
            if phase=="snapshot_authorized":barrier.wait(3)
        with ThreadPoolExecutor(2) as e:
            fs=[e.submit(self.snap,x,hook=hook,g=SnapshotStore(self.root,self.key)) for x in r]
            self.assertEqual([f.result(10)["data"] for f in fs],[b"ABCD",b"ABCD"])
    def test_revoke_during_snapshot(self):
        m=self.seed();r=self.raw(m);token=self.g.fixture_request("a","s",r,100)
        def hook(phase):
            if phase=="snapshot_authorized":fixture_takeover(self.g,"S","F",1,0,4,"0000_auto")
        self.fault("VERSION_CONFLICT",self.snap,r,token,hook)
        self.fault("ACCESS_DENIED",self.snap,r,token)
        with self.g.db() as c:self.assertIsNone(c.execute("SELECT 1 FROM fixture_nonce WHERE nonce=?",(token["body"]["nonce"],)).fetchone())
    def test_expiry_and_replay_race(self):
        m=self.seed();r=self.raw(m);token=self.g.fixture_request("a","s",r,100)
        def expire(phase):
            if phase=="finalize_locked":self.t=130
        self.fault("PERMIT_EXPIRED",self.snap,r,token,expire);self.t=100
        barrier=threading.Barrier(2)
        def hook(phase):
            if phase=="before_finalize":barrier.wait(3)
        def read():
            try:return self.snap(r,token,hook)["data"]
            except Fault as e:return e.code
        with ThreadPoolExecutor(2) as e:out=list(e.map(lambda _:read(),range(2)))
        self.assertCountEqual(out,[b"ABCD","REPLAY"])
    def test_global_read_cohort_and_writer_barrier(self):
        a=Gate(self.root);b=Gate(self.root);key=("S","F")
        r1=a.reserve(key,"R",1,10);r2=b.reserve(key,"R",1,10);w=b.reserve(key,"W",1,10);r3=a.reserve(key,"R",1,10)
        self.assertTrue(a.try_start(r1));self.assertTrue(b.try_start(r2));self.assertFalse(b.try_start(w));self.assertFalse(a.try_start(r3))
        a.release(r1);b.release(r2);self.assertTrue(b.try_start(w));self.assertFalse(a.try_start(r3))
        b.release(w);self.assertTrue(a.try_start(r3));a.release(r3)
        self.assertEqual(a.metrics(),dict(queued=0,running=0))
    def test_actual_process_gate(self):
        a=Gate(self.root);w=a.reserve(("S","F"),"W",1,10);self.assertTrue(a.try_start(w))
        code="import sys;from linker.abc_global_gate import Gate;g=Gate(sys.argv[1]);t=g.reserve(('S','F'),'R',1,5);print(g.try_start(t));g.release(t)"
        try:
            r=subprocess.run([sys.executable,"-c",code,self.root],capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(r.stdout.strip(),"False")
        finally:a.release(w)
    def test_geometry_and_current_policy(self):
        m=self.seed()
        with Pipeline(self.g,self.root,clock=lambda:100) as ch:
            for i in range(3):self.assertEqual(self.send(ch,self.raw(m)).result(15)["data"],b"ABCD")
            self.assertEqual(ch.cache.metrics()["hits"],2)
            fixture_takeover(self.g,"S","F",1,0,4,"0000_auto")
            self.fault("ACCESS_DENIED",self.send(ch,self.raw(m)).result,15)
            self.assertEqual(ch.cache.metrics()["hits"],2)
    def test_historical_geometry(self):
        m=self.seed();r=self.raw(m,"INSERT",2,0,b"X")
        with Pipeline(self.g,self.root,clock=lambda:100) as ch:
            v=self.send(ch,r,b"X").result(15)["manifest"]
            for i in range(2):
                result=self.send(ch,self.raw(v,n=8,anchor=m,code="11")).result(15)
                self.assertEqual(result["data"],b"ABCDEFGH");self.assertFalse(result["metrics"]["compact"])
            self.assertEqual(ch.cache.metrics()["hits"],1)
    def test_pipeline_runtime_and_benchmark(self):
        ms=[self.seed("F"+str(i),bytes([65+i])*(1<<20)) for i in range(4)]
        with Pool(2,8) as pool,FastChannel(self.g,pool=pool,parallel=4,clock=lambda:100) as old,Pipeline(self.g,self.root,pool=pool,parallel=4,clock=lambda:100) as new:
            for m in ms:
                self.send(old,self.raw(m,n=4096)).result(15);self.send(new,self.raw(m,n=4096)).result(15)
            samples={"old":[],"new":[]};last=[]
            for k in range(3):
                for label,ch in (("old",old),("new",new)):
                    t=time.perf_counter();fs=[self.send(ch,self.raw(ms[i%4],n=4096)) for i in range(12)]
                    out=[f.result(20) for f in fs];samples[label].append(time.perf_counter()-t)
                    for i,r in enumerate(out):self.assertEqual(r["data"],bytes([65+i%4])*4096)
                    if label=="new":last.extend(r["metrics"]["final_transaction_ns"]/1e6 for r in out)
            print("SNAPSHOT_BENCH",json.dumps(dict(samples_s=samples,median_rps={k:12/statistics.median(v) for k,v in samples.items()},final_tx_median_ms=statistics.median(last),cache=new.cache.metrics()),sort_keys=True),flush=True)
        with PipelineRuntime(self.root,self.key,clock=lambda:100) as rt:
            r=self.raw(ms[0]);self.assertEqual(rt.submit("a","s",r,self.g.fixture_request("a","s",r,100)).result(15)["data"],b"AAAA")
if __name__=="__main__":unittest.main()
