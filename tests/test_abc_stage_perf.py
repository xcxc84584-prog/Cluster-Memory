"""Performance-only CLI and real runtime configuration tests."""
import hashlib,json,secrets,subprocess,sys,tempfile,threading,unittest
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.abc_perf_profile import Profiles,defaults,SCHEMA
from linker.abc_perf_cli import parse_changes
from linker.abc_perf_runtime import Runtime
from linker.abc_apm_fixture import run,fixture_takeover
class Perf(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=t.name
        self.db=Profiles(self.root)
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def test_schema_and_protected(self):
        before=self.db.show();self.assertEqual(len(SCHEMA),24)
        for k in ("RWXD","B.permission","agent.max","X","P","G.synchronous","G.validation","permit.ttl","MainCore.key","Linker.route","G.max_blob","G.skip_hash"):
            self.fault("INVALID_CONFIG",self.db.update,0,{k:1})
        self.fault("INVALID_CONFIG",self.db.update,0,{"A.workers":True})
        self.fault("INVALID_CONFIG",self.db.update,0,{"A.workers":9})
        self.fault("INVALID_CONFIG",self.db.update,0,{"PSC.parallel":8,"PSC.capacity":4})
        self.fault("RESOURCE_LIMIT",self.db.update,0,{"PSC.parallel":8,"G.sqlite_cache_kib":16384,"PSC.request_budget_mib":128})
        self.fault("INVALID_CONFIG",parse_changes,["A.workers=2","A.workers=3"])
        self.assertEqual(self.db.show(),before);self.assertEqual(self.db.history(),[])
    def test_atomic_cas_persistence(self):
        v=self.db.update(0,{"A.workers":3,"C.compact":False})
        self.assertEqual(v["generation"],1);self.assertEqual(Profiles(self.root).show(),v)
        self.fault("VERSION_CONFLICT",self.db.update,0,{"B.workers":4})
        self.assertEqual(self.db.update(1,{"A.workers":3}),v)
        self.assertEqual(self.db.history()[0]["changes"],{"A.workers":3,"C.compact":False})
        self.assertEqual(self.db.update(1,defaults())["generation"],2)
    def test_competing_config(self):
        def change(v):
            try:return self.db.update(0,{"A.workers":v})["generation"]
            except Fault as e:return e.code
        with ThreadPoolExecutor(2) as ex:r=list(ex.map(change,[3,4]))
        self.assertCountEqual(r,[1,"VERSION_CONFLICT"]);self.assertEqual(len(self.db.history()),1)
    def cli(self,*a):
        p=subprocess.run([sys.executable,"-m","linker.abc_perf_cli","--state-dir",self.root,*a],capture_output=True,text=True,timeout=20)
        return p.returncode,json.loads(p.stdout)
    def test_real_cli(self):
        self.assertEqual(self.cli("show")[1]["result"]["generation"],0)
        self.assertEqual(len(self.cli("schema")[1]["result"]),24)
        code,r=self.cli("set","--expected","0","A.workers=4","PSC.plan_cache=false")
        self.assertEqual(code,0);self.assertEqual(r["result"]["values"]["A.workers"],4)
        self.assertEqual(self.cli("set","--expected","1","B.permission=1111")[0],2)
        self.assertEqual(self.cli("set","--expected","0","B.workers=3")[1]["code"],"VERSION_CONFLICT")
        self.assertEqual(self.cli("history")[1]["result"][0]["generation"],1)
        self.assertEqual(self.cli("reset","--expected","1")[1]["result"]["values"],defaults())
    def test_runtime_application_and_busy(self):
        with Runtime(self.root,secrets.token_bytes(32),clock=lambda:100) as rt:
            self.db.update(0,{"A.workers":3,"B.workers":1,"C.workers":4,"A.backlog":2,"B.timeout_ms":500,"PSC.parallel":2,"PSC.capacity":8,"PSC.per_key":2,"PSC.request_budget_mib":8,"PSC.queue_wait_ms":250,"PSC.cache_entries":16,"PSC.cache_budget_mib":1,"G.sqlite_cache_kib":2048,"G.lock_wait_ms":750,"C.compact":False,"FG.node_cache":False,"B.origin_cache_entries":16,"FG.node_cache_entries":128,"FG.node_cache_budget_mib":1})
            entered=threading.Event();release=threading.Event()
            def job():entered.set();release.wait(3)
            f=rt.channel.lanes.submit(("S","F"),job)
            try:
                self.assertTrue(entered.wait(2))
                self.fault("BUSY",rt.refresh);self.assertEqual(rt.metrics()["active_generation"],0)
            finally:release.set()
            f.result(5)
            with rt.channel.lanes.cv:
                self.assertTrue(rt.channel.lanes.cv.wait_for(lambda:rt.channel.lanes.pending==0,timeout=3))
            self.assertEqual(rt.refresh(),1)
            self.assertEqual([len(rt.pool.pools[r].slots[r]) for r in ("A","B","C")],[3,1,4])
            self.assertEqual(rt.pool.pools["A"].admit["A"]._initial_value,5)
            self.assertEqual(rt.pool.pools["B"].timeout,.5)
            self.assertEqual(len(rt.channel.lanes.threads),2);self.assertEqual(rt.channel.lanes.capacity,8)
            self.assertEqual(rt.channel.lanes.per_key,2);self.assertEqual(rt.channel.lanes.budget,8<<20)
            self.assertEqual(rt.channel.queue_wait,.25);self.assertEqual(rt.channel.cache.entries,16)
            self.assertEqual(rt.channel.cache.budget,1<<20);self.assertFalse(rt.channel.compact);self.assertFalse(rt.channel.cache_nodes)
            self.assertEqual(rt.store._origin_cache_entries,16);self.assertEqual(rt.store._node_cache_entries,128);self.assertEqual(rt.store._node_cache_budget,1<<20)
            with rt.store.db() as c:
                self.assertEqual(c.execute("PRAGMA cache_size").fetchone()[0],-2048)
                self.assertEqual(c.execute("PRAGMA busy_timeout").fetchone()[0],750)
                self.assertEqual(c.execute("PRAGMA synchronous").fetchone()[0],2)
    def test_crud_after_profile_change(self):
        with Runtime(self.root,secrets.token_bytes(32),clock=lambda:100) as rt:
            g=rt.store;g.fixture_session("S","F","a","s","1111",True)
            data=b"ABCDEFGH"
            raw=dict(contract_version="abc-command/2",operation_id="seed",operation="CREATE",target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",data_ref=dict(id="d",bytes=8,sha256=hashlib.sha256(data).hexdigest(),encoding="binary"))
            m=run(g,"a","s",raw,g.fixture_request("a","s",raw,100),data,g.fixture_source("a","s",raw,data,"generated",100))["manifest"]
            def point(w):return dict(S="S",F="F",L=1,W=w,V=m["V"])
            r=dict(raw,operation_id="read",operation="READ",target=dict(kind="coordinate_range",start=point(1),end=point(5)),expected_current_revision=m["V"],expected_iteration=m["I"]);r.pop("data_ref")
            token=g.fixture_request("a","s",r,100)
            self.db.update(0,{"PSC.parallel":2,"PSC.plan_cache":False,"C.compact":False,"G.sqlite_cache_kib":1024})
            self.assertEqual(rt.refresh(),1);self.assertEqual(rt.store.inspect("S","F"),m)
            self.assertEqual(rt.store.fixture_record("S","F",1)["rows"][0]["permission"],"1101_agent")
            self.assertEqual(rt.submit("a","s",r,token).result(20)["data"],b"ABCD")
            fixture_takeover(rt.store,"S","F",1,0,4,"0000_auto")
            self.fault("ACCESS_DENIED",rt.submit("a","s",r,rt.store.fixture_request("a","s",r,100)).result,20)
if __name__=="__main__":unittest.main()
