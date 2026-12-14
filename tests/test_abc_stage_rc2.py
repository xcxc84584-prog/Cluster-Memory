"""RC2 storage maintenance and read-only fast path, isolated test data only."""
import hashlib,json,secrets,statistics,tempfile,time,unittest
from common import Fault
from linker.managed_wire import digest
from linker.abc_apm_fixture import run
from plugins.G.managed_maintenance import collect
from plugins.G.managed_nodes import Port
from plugins.G.managed_cached_port import CachedPort
import test_abc_stage_snapshot as snapshots
class RC2(unittest.TestCase):
    def setUp(self):
        self.x=snapshots.SnapshotTests();self.x.setUp();self.addCleanup(self.x.doCleanups);self.g=self.x.g
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def edit(self,m,op,p,n,b=b"",**kw):
        r=self.x.raw(m,op,p,n,b)
        return run(self.g,"a","s",r,self.g.fixture_request("a","s",r,100),b,self.g.fixture_source("a","s",r,b,"generated",100) if b else None,**kw)
    def test_gc_retains_history_stage_and_evidence(self):
        a=self.x.seed();m=self.edit(a,"INSERT",2,0,b"X")["manifest"]
        m=self.edit(m,"DELETE",2,1)["manifest"]
        st=self.edit(m,"INSERT",3,0,b"Y",stage_id="pending")
        with self.g.db(True) as c:
            b=b"orphan fixture blob";c.execute("INSERT INTO blobs VALUES(?,?)",(hashlib.sha256(b).hexdigest(),b))
            obj={"kind":"unreachable-fixture"};Port(c).put(digest(obj),obj)
        def evidence():
            with self.g.db() as c:return [c.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in ("versions","receipts","fixture_nonce","apm_origin","apm_audit","apm_stage")]
        before=evidence();dry=collect(self.g);self.assertGreater(dry["orphan_nodes"],0);self.assertGreaterEqual(dry["orphan_blobs"],1);self.assertEqual(evidence(),before)
        self.assertEqual(collect(self.g,True),dict(dry,applied=True))
        self.assertEqual(evidence(),before);self.assertEqual(self.g.inspect("S","F",a["V"]),a)
        self.assertEqual(self.g.fixture_stage_status("pending","a","s",100)["state"],"SEALED")
        self.assertEqual(self.x.snap(self.x.raw(m,n=8))["data"],b"ABCDEFGH")
        r=self.x.raw(m,n=8,anchor=a,code="11");self.assertEqual(self.x.snap(r)["data"],b"ABCDEFGH")
        after=collect(self.g);self.assertEqual(after["orphan_nodes"],0);self.assertEqual(after["orphan_blobs"],0)
        print("RC2_GC",json.dumps(dry,sort_keys=True),flush=True)
    def test_gc_unknown_schema_and_corruption_fail_closed(self):
        m=self.x.seed()
        with self.g.db(True) as c:
            c.execute("CREATE TABLE future_roots(id TEXT)")
        self.fault("INVALID_CONFIG",collect,self.g,True)
        with self.g.db(True) as c:
            c.execute("DROP TABLE future_roots")
            c.execute("UPDATE blobs SET data=? WHERE id=?",(b"corrupt!",hashlib.sha256(b"ABCDEFGH").hexdigest()))
            n=c.execute("SELECT count(*) FROM nodes").fetchone()[0]
        self.fault("HASH_MISMATCH",collect,self.g,True)
        with self.g.db() as c:self.assertEqual(c.execute("SELECT count(*) FROM nodes").fetchone()[0],n)
    def test_readonly_port_and_benchmark(self):
        m=self.x.seed()
        with self.g.db(True) as c:
            p=Port(c)
            for i in range(2048):
                n=dict(kind="fixture-benchmark-unused",i=i,body="x"*256)
                p.put(digest(n),n)
        samples={"old":[],"readonly":[]};queries=[]
        with self.g.db() as c:
            c.execute("BEGIN");c.execute("PRAGMA query_only=ON");c.set_trace_callback(queries.append)
            for i in range(20):
                for name,ro in (("old",False),("readonly",True)):
                    t=time.perf_counter_ns();p=CachedPort(c,readonly=ro);p.get(m["root"]);samples[name].append((time.perf_counter_ns()-t)/1e6)
            self.fault("ACCESS_DENIED",Port(c,readonly=True).put,m["root"],{})
            self.assertEqual(sum("sum(length(body))" in q for q in queries),20)
        print("RC2_PORT_BENCH",json.dumps(dict(samples=20,metadata_rows=2048,median_ms={k:statistics.median(v) for k,v in samples.items()},quota_scans_old=20,quota_scans_readonly=0),sort_keys=True),flush=True)
if __name__=="__main__":unittest.main()
