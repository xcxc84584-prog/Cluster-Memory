"""RC3 bounded maintenance, principal fairness and read-only hot path."""
import hashlib,json,time,threading,unittest,tempfile
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.abc_apm_fixture import run
from linker.abc_global_gate import Gate,ACTOR_BYTES
from plugins.G.managed_maintenance import collect
import test_abc_stage_snapshot as snapshots
class RC3(unittest.TestCase):
    def setUp(self):
        self.x=snapshots.SnapshotTests();self.x.setUp();self.addCleanup(self.x.doCleanups);self.g=self.x.g
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def seal(self,m,id,data,now):
        r=self.x.raw(m,"INSERT",2,0,data)
        t=self.g.fixture_request("a","s",r,now);s=self.g.fixture_source("a","s",r,data,"generated",now)
        q=run(self.g,"a","s",r,t,data,s,now,stage_id=id,clock=lambda:now)
        return r,t,s,q
    def test_expired_stage_retirement(self):
        m=self.x.seed();r,t,s,old=self.seal(m,"old",b"Y"*1024,100)
        _,_,_,fresh=self.seal(m,"fresh",b"Z"*2048,200)
        dry=collect(self.g,expire_before=220)
        self.assertEqual(dry["newly_retired_stages"],1);self.assertEqual(dry["retained_stages"],1)
        self.assertEqual(self.g.fixture_stage_status("old","a","s",100)["state"],"SEALED")
        result=collect(self.g,True,220)
        self.assertEqual(result,dict(dry,applied=True))
        self.assertEqual(self.g.fixture_stage_status("old","a","s",100)["state"],"EXPIRED")
        self.assertEqual(self.g.fixture_stage_status("fresh","a","s",200)["state"],"SEALED")
        self.fault("STAGE_UNAVAILABLE",run,self.g,"a","s",r,t,b"Y"*1024,s,100,stage_id="old",final_token=old["token"],clock=lambda:100)
        with self.g.db() as c:
            self.assertIsNone(c.execute("SELECT 1 FROM blobs WHERE id=?",(hashlib.sha256(b"Y"*1024).hexdigest(),)).fetchone())
            self.assertIsNotNone(c.execute("SELECT 1 FROM blobs WHERE id=?",(hashlib.sha256(b"Z"*2048).hexdigest(),)).fetchone())
            self.assertEqual(c.execute("SELECT count(*) FROM apm_stage").fetchone()[0],2)
        self.assertEqual(self.g.inspect("S","F"),m);self.assertEqual(collect(self.g)["orphan_nodes"],0)
        print("RC3_RETIRE",json.dumps(result,sort_keys=True),flush=True)
    def test_retirement_atomic_on_corruption(self):
        m=self.x.seed();self.seal(m,"old",b"Y",100)
        with self.g.db(True) as c:
            c.execute("UPDATE blobs SET data=? WHERE id=?",(b"corrupt!",hashlib.sha256(b"ABCDEFGH").hexdigest()))
        self.fault("HASH_MISMATCH",collect,self.g,True,220)
        self.assertEqual(self.g.fixture_stage_status("old","a","s",100)["state"],"SEALED")
    def test_principal_quota_cross_instances(self):
        a=Gate(self.x.root);b=Gate(self.x.root);tickets=[]
        try:
            for i in range(16):tickets.append((a,a.reserve(("S","F"+str(i)),"R",1,20,principal="actor-a")))
            self.fault("RESOURCE_LIMIT",b.reserve,("S","new"),"R",1,20,principal="actor-a")
            other=b.reserve(("S","new"),"R",1,20,principal="actor-b");tickets.append((b,other))
            for _,i in tickets[:4]:self.assertTrue(a.try_start(i))
            self.assertFalse(a.try_start(tickets[4][1]))
            self.assertTrue(b.try_start(other))
            self.fault("RESOURCE_LIMIT",b.reserve,("S","big"),"R",ACTOR_BYTES,20,principal="actor-b")
            self.assertEqual(a.metrics()["running"],5)
        finally:
            for g,i in tickets:g.release(i)
    def test_wait_read_hint(self):
        a=Gate(self.x.root);b=Gate(self.x.root);key=("S","F")
        w=a.reserve(key,"W",1,10,principal="a");r=b.reserve(key,"R",1,10,principal="b")
        self.assertTrue(a.try_start(w));self.assertFalse(b.ready_hint(r))
        counts={"write_attempts":0,"read_hints":0};start=b.try_start;hint=b.ready_hint;seen=threading.Event()
        def attempt(i):counts["write_attempts"]+=1;return start(i)
        def read(i):
            counts["read_hints"]+=1
            q=hint(i)
            if counts["read_hints"]>=5:seen.set()
            return q
        b.try_start=attempt;b.ready_hint=read
        with ThreadPoolExecutor(1) as e:
            future=e.submit(b.wait,r)
            try:
                self.assertTrue(seen.wait(5));self.assertEqual(counts["write_attempts"],1)
            finally:a.release(w)
            future.result(5)
        self.assertEqual(counts["write_attempts"],2);b.release(r)
        print("RC3_WAIT",json.dumps(counts,sort_keys=True),flush=True)
    def test_legacy_read_no_node_quota_scan(self):
        m=self.x.seed();r=self.x.raw(m,n=8)
        # Trace actual APM transaction through a temporary store subclass.
        from contextlib import contextmanager
        from linker.abc_snapshot_pipeline import SnapshotStore
        queries=[]
        class Traced(SnapshotStore):
            @contextmanager
            def db(self,write=False):
                with super().db(write) as c:
                    c.set_trace_callback(queries.append);yield c
        g=Traced(self.x.root,self.x.key);queries.clear()
        q=run(g,"a","s",r,g.fixture_request("a","s",r,100))
        self.assertEqual(q["data"],b"ABCDEFGH")
        self.assertFalse(any("sum(length(body))" in x for x in queries))
if __name__=="__main__":unittest.main()
