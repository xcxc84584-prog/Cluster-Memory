"""Fourth integration: FIFO, cache isolation, real APM and benchmark."""
import hashlib,json,secrets,tempfile,threading,time,statistics,unittest
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.abc_lane_fixture import Sequencer
from linker.abc_fast_channel import FastChannel,PlanCache
from linker.abc_pool_fixture import Pool
from linker.abc_apm_fixture import run,fixture_takeover
from plugins.G.managed_apm import APMStore
class FastChannelTests(unittest.TestCase):
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def setup_store(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        g=APMStore(tmp.name,secrets.token_bytes(32))
        return g
    def create(self,g,f,b=b"ABCDEFGH"):
        g.fixture_session("S",f,"a","s","1111",True)
        raw=dict(contract_version="abc-command/2",operation_id="create-"+f,operation="CREATE",target=dict(kind="filename",storage="S",name=f,scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",data_ref=dict(id="data",bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),encoding="binary"))
        return run(g,"a","s",raw,g.fixture_request("a","s",raw,100),b,g.fixture_source("a","s",raw,b,"generated",100))["manifest"]
    def raw(self,m,op="READ",oid="read",p=0,n=4,data=b""):
        def x(k):return dict(S=m["S"],F=m["F"],L=1,W=k+1,V=m["V"])
        r=dict(contract_version="abc-command/2",operation_id=oid,operation=op,target=dict(kind="coordinate_range",start=x(p),end=x(p+n)),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",expected_current_revision=m["V"],expected_iteration=m["I"])
        if data:r["data_ref"]=dict(id="data",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary")
        return r
    def send(self,ch,g,r,b=b"",actor="a",session="s",**kw):
        return ch.submit(actor,session,r,g.fixture_request(actor,session,r,100),b,g.fixture_source(actor,session,r,b,"generated",100) if b else None,**kw)
    def test_fifo_and_parallel(self):
        entered=threading.Event();release=threading.Event();order=[]
        with Sequencer(2,8,4) as q:
            def first():
                order.append("a1");entered.set();self.assertTrue(release.wait(3));order.append("a1-end")
            a=q.submit("a",first);self.assertTrue(entered.wait(2))
            b=q.submit("a",lambda:order.append("a2"))
            c=q.submit("b",lambda:order.append("b1"))
            try:c.result(timeout=2);self.assertEqual(order,["a1","b1"])
            finally:release.set()
            a.result(timeout=3);b.result(timeout=3)
        self.assertEqual(order,["a1","b1","a1-end","a2"])
        self.assertEqual(q.metrics()["peak_active"],2)
    def test_limits_cancel_and_deadline(self):
        entered=threading.Event();release=threading.Event();called=[]
        with Sequencer(1,3,3,1<<20) as q:
            def block():entered.set();release.wait(3)
            a=q.submit("a",block,weight=600000);self.assertTrue(entered.wait(2))
            try:
                self.fault("RESOURCE_LIMIT",q.submit,"b",lambda:None,weight=500000)
                b=q.submit("a",lambda:called.append(1),queue_ttl=.02)
                c=q.submit("a",lambda:called.append(2));self.assertTrue(c.cancel())
                self.fault("RESOURCE_LIMIT",q.submit,"b",lambda:None)
                time.sleep(.04)
            finally:release.set()
            a.result(timeout=3);self.fault("LINKER_UNAVAILABLE",b.result,3)
        self.assertEqual(called,[]);self.assertEqual(q.metrics()["expired"],1)
        self.assertEqual(q.metrics()["outstanding"],0)
    def test_cache_detached_scope_and_bypass(self):
        cache=PlanCache(2,65536);calls=[]
        def worker(t,o,p):calls.append((t,o));return dict(result=[1])
        raw={"operation":"READ"};scope=("a","s","S","F")
        a=cache.dispatch(worker,scope,"A","command.normalize",raw);a["result"].append(2)
        self.assertEqual(cache.dispatch(worker,scope,"A","command.normalize",raw),dict(result=[1]))
        cache.dispatch(worker,("a","other","S","F"),"A","command.normalize",raw)
        for i in range(2):cache.dispatch(worker,scope,"B","apm.evaluate",raw)
        for i in range(2):cache.dispatch(worker,scope,"A","command.normalize",{"operation":"UPDATE"})
        cache.dispatch(worker,scope,"A","command.normalize",{"operation":"READ","x":1})
        self.assertEqual(len(calls),7);self.assertEqual(cache.metrics()["hits"],1);self.assertEqual(cache.metrics()["evictions"],1)
    def test_read_cache_rechecks_policy_and_nonce(self):
        g=self.setup_store();m=self.create(g,"F");r=self.raw(m)
        with FastChannel(g,clock=lambda:100) as ch:
            token=g.fixture_request("a","s",r,100)
            self.assertEqual(ch.submit("a","s",r,token).result(15)["data"],b"ABCD")
            self.assertEqual(self.send(ch,g,r).result(15)["data"],b"ABCD")
            self.assertEqual(ch.metrics()["cache"]["hits"],2)
            self.fault("REPLAY",ch.submit("a","s",r,token).result,15)
            fixture_takeover(g,"S","F",1,0,4,"0000_auto")
            self.fault("ACCESS_DENIED",self.send(ch,g,r).result,15)
            self.assertGreaterEqual(ch.metrics()["cache"]["hits"],3)
            self.assertGreaterEqual(ch.metrics()["cache"]["misses"],3)
    def test_same_resource_cas_and_snapshot(self):
        g=self.setup_store();m=self.create(g,"F")
        r=self.raw(m,"UPDATE","first",1,1,b"X");q=self.raw(m,"UPDATE","second",2,1,b"Y")
        with FastChannel(g,parallel=2,clock=lambda:100) as ch:
            a=self.send(ch,g,r,b"X");r["target"]["start"]["W"]=7
            b=self.send(ch,g,q,b"Y")
            v=a.result(15)["manifest"];self.fault("VERSION_CONFLICT",b.result,15)
            self.assertEqual(self.send(ch,g,self.raw(v,oid="verify",n=8)).result(15)["data"],b"AXCDEFGH")
    def test_multi_resource_load(self):
        g=self.setup_store();ms=[self.create(g,"F"+str(i),bytes([65+i])*4096) for i in range(4)]
        with FastChannel(g,parallel=4,capacity=32,per_key=8,clock=lambda:100) as ch:
            for m in ms:self.send(ch,g,self.raw(m)).result(15)
            start=time.perf_counter()
            futures=[self.send(ch,g,self.raw(ms[i%4],oid="load-"+str(i),n=128)) for i in range(24)]
            for i,f in enumerate(futures):self.assertEqual(f.result(20)["data"],bytes([65+i%4])*128)
            elapsed=time.perf_counter()-start
            print("LANE_LOAD",json.dumps(dict(requests=24,seconds=elapsed,rps=24/elapsed,**ch.metrics()),sort_keys=True),flush=True)
    def test_benchmark(self):
        g=self.setup_store();m=self.create(g,"F",bytes(range(256))*4096);r=self.raw(m,n=4096)
        with Pool(2) as pool,FastChannel(g,pool=pool,cache=False,clock=lambda:100) as slow,FastChannel(g,pool=pool,clock=lambda:100) as fast:
            self.send(slow,g,r).result(15);self.send(fast,g,r).result(15)
            samples={"uncached":[],"cached":[]}
            for i in range(12):
                for label,ch in (("uncached",slow),("cached",fast)):
                    t=time.perf_counter();out=self.send(ch,g,r).result(15);samples[label].append((time.perf_counter()-t)*1000)
                    self.assertEqual(out["data"],bytes(range(256))*16)
            self.assertEqual(fast.metrics()["cache"]["hits"],24)
            print("LANE_BENCH",json.dumps(dict(median_ms={k:statistics.median(v) for k,v in samples.items()},samples=samples,cache=fast.metrics()["cache"]),sort_keys=True),flush=True)
if __name__=="__main__":unittest.main()
