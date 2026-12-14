"""Persistent pool performance and isolation tests, no live routing."""
import io,struct,threading,time,statistics,json,tempfile,secrets,hashlib,unittest
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.abc_pool_fixture import Pool
from linker.abc_pool_wire import receive,result
from linker.abc_wire import MAX_FRAME
from linker.abc_isolated_fixture import call
from linker.abc_apm_fixture import run
from plugins.G.managed_apm import APMStore
def raw(i):
    return dict(contract_version="abc-command/2",operation_id="pool-"+str(i),operation="CREATE",target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
class PoolTests(unittest.TestCase):
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def test_frames(self):
        self.fault("RESOURCE_LIMIT",receive,io.BytesIO(struct.pack(">I",MAX_FRAME+1)))
        self.fault("RESOURCE_LIMIT",receive,io.BytesIO(b"\0"*4))
        with self.assertRaises(EOFError):receive(io.BytesIO(struct.pack(">I",10)+b"{}"))
        self.fault("PROTOCOL_ERROR",result,dict(request_id="a",trace_id="b"),dict(protocol="linker/1",request_id="x",trace_id="b"))
    def test_reuse_error_and_recovery(self):
        with Pool(1) as p:
            x=p("A","command.normalize",raw(1))
            self.assertEqual(x,call("A","command.normalize",raw(1)))
            self.fault("UNSUPPORTED_OPERATION",p,"A","apm.evaluate",{})
            self.fault("INVALID_REQUEST",p,"A","command.normalize",{})
            self.assertEqual(p.metrics()["starts"],1)
            p.slots["A"][0].p.kill();p.slots["A"][0].p.wait()
            self.assertEqual(p("A","command.normalize",raw(2))["command"]["operation_id"],"pool-2")
            self.assertEqual(p.metrics()["starts"],2)
        self.fault("LINKER_UNAVAILABLE",p,"A","command.normalize",raw(3))
    def test_backpressure(self):
        with Pool(1,0) as p:
            p("A","command.normalize",raw(0))
            slot=p.slots["A"][0];old=slot.exchange;entered=threading.Event();release=threading.Event()
            def block(frame):
                entered.set();release.wait(3);return old(frame)
            slot.exchange=block
            with ThreadPoolExecutor(1) as ex:
                f=ex.submit(p,"A","command.normalize",raw(1))
                try:
                    self.assertTrue(entered.wait(3))
                    self.fault("RESOURCE_LIMIT",p,"A","command.normalize",raw(2))
                    self.fault("BUSY",p.close)
                finally:release.set()
                self.assertEqual(f.result(timeout=5)["command"]["operation_id"],"pool-1")
            self.assertEqual(p.metrics()["rejected"],1)
    def test_parallel_load(self):
        with Pool(4,8) as p:
            def f(i):return p("A","command.normalize",raw(i))["command"]["operation_id"]
            start=time.perf_counter()
            with ThreadPoolExecutor(8) as ex:out=list(ex.map(f,range(256)))
            elapsed=time.perf_counter()-start
            self.assertEqual(out,["pool-"+str(i) for i in range(256)])
            self.assertEqual(p.metrics()["starts"],4)
            print("POOL_LOAD",json.dumps(dict(requests=256,seconds=elapsed,rps=256/elapsed,**p.metrics())),flush=True)
    def test_b_and_compact_integration(self):
        with tempfile.TemporaryDirectory() as tmp,Pool(2) as p:
            g=APMStore(tmp,secrets.token_bytes(32));g.fixture_session("S","F","a","s","1111",True)
            b=b"ABCDEFGH";r=raw(1);r["data_ref"]=dict(id="data",bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),encoding="binary")
            m=run(g,"a","s",r,g.fixture_request("a","s",r,100),b,g.fixture_source("a","s",r,b,"generated",100),dispatch=p)["manifest"]
            q=raw(2);q["operation"]="READ"
            def x(n):return dict(S="S",F="F",L=1,W=n+1,V=m["V"])
            q.update(target=dict(kind="coordinate_range",start=x(1),end=x(4)),expected_current_revision=m["V"],expected_iteration=m["I"])
            got=run(g,"a","s",q,g.fixture_request("a","s",q,100),dispatch=p)
            self.assertEqual(got["data"],b"BCD");self.assertTrue(got["metrics"]["compact"])
            args=dict(rows=[dict(start=0,end=8,permission="1111_agent",taken=False)],length=8,start=0,end=8,required="0010",ceiling="1111",actor="a",creator="a")
            self.assertEqual(p("B","apm.evaluate",args)["decision"],"DENIED")
    def test_benchmark(self):
        with Pool(1) as p:
            p("A","command.normalize",raw(0))
            samples={"oneshot":[],"pool":[]}
            for i in range(12):
                for label,fn in (("oneshot",call),("pool",p)):
                    t=time.perf_counter();res=fn("A","command.normalize",raw(i));samples[label].append((time.perf_counter()-t)*1000)
                    self.assertEqual(res["command"]["operation_id"],"pool-"+str(i))
            print("POOL_BENCH",json.dumps(dict(median_ms={k:statistics.median(v) for k,v in samples.items()},samples=samples)),flush=True)
if __name__=="__main__":unittest.main()
