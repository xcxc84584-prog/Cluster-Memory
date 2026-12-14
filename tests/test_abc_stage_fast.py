"""ABCFG fast path equivalence, shared seal and cache security."""
import hashlib,secrets,tempfile,unittest,json,statistics,time
from common import Fault
from linker.managed_wire import digest
from linker.abc_apm_fixture import run
from plugins.G.managed_apm import APMStore
from plugins.G.managed_cached_port import CachedPort
from plugins.G.managed_stage_kernel import seal,open_seal
from plugins.C.tasks.C_T006 import execute as compact
from plugins.C.tasks.C_T003 import execute as mutation
from plugins.C.tasks.C_T004 import execute as read
from plugins.C.tasks.C_T005 import execute as multi
from plugins.A.tasks.A_T001 import execute as normalize
def sha(b):return hashlib.sha256(b).hexdigest()
class Fast(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.key=secrets.token_bytes(32)
        self.g=APMStore(t.name,self.key);self.i=0
        self.g.fixture_session("S","F","a","s","1111",True)
    def raw(self,op,p=0,d=0,data=b"",code="00",anchor=None):
        self.i+=1;m=None if op=="CREATE" else self.g.inspect("S","F")
        if m:
            a=anchor or m
            def x(n):return dict(S="S",F="F",L=1,W=n+1,V=a["V"])
            target=dict(kind="coordinate_range",start=x(p),end=x(p+d))
        else:target=dict(kind="filename",storage="S",name="F",scope="whole")
        r=dict(contract_version="abc-command/2",operation_id="fast-"+str(self.i),operation=op,target=target,location_code=code,coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if m:r.update(expected_current_revision=m["V"],expected_iteration=m["I"])
        if data:r["data_ref"]=dict(id="data",bytes=len(data),sha256=sha(data),encoding="binary")
        return r
    def request(self,r,b=b""):
        return r,self.g.fixture_request("a","s",r,100),b,self.g.fixture_source("a","s",r,b,"generated",100) if b else None
    def send(self,r,**kw):return run(self.g,"a","s",*r,**kw)
    def seed(self,b=b"ABCDEFGH"):return self.send(self.request(self.raw("CREATE",data=b),b))["manifest"]
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def test_compact_equivalence(self):
        m=self.seed();es=[[1,0,8]]
        for code in ("00","01","10","11"):
            for op,p,d,data in (("READ",1,4,b""),("INSERT",3,0,b"X"),("UPDATE",2,2,b"X"),("DELETE",1,3,b"")):
                r=normalize(self.raw(op,p,d,data,code))["command"]
                a=dict(command=r,anchor=m,current=m)
                fn=read if op=="READ" else multi if op=="DELETE" and code=="11" else mutation
                self.assertEqual(compact(a)["plan"],fn(dict(a,old_extents=es,current_extents=es))["plan"])
        self.send(self.request(self.raw("INSERT",3,0,b"X"),b"X"))
        req=self.request(self.raw("READ",0,8,code="11",anchor=m))
        got=self.send(req);self.assertFalse(got["metrics"]["compact"]);self.assertEqual(got["data"],b"ABCDEFGH")
    def test_reseal_tampered_descriptor(self):
        self.seed();r=self.request(self.raw("INSERT",2,0,b"X"),b"X");self.send(r,stage_id="x")
        with self.g.db(True) as c:
            body=json.loads(c.execute("SELECT body FROM apm_stage WHERE id='x'").fetchone()[0]);body["expires"]+=100
            c.execute("UPDATE apm_stage SET body=?,seal=? WHERE id='x'",(json.dumps(body),digest(body)))
        self.fault("INVALID_PERMIT",self.send,r,stage_id="x")
    def test_domain_separation(self):
        b={"id":"x"};tag=seal(self.key,"apm",b)
        self.assertEqual(open_seal(self.key,"apm",json.dumps(b),tag),b)
        self.fault("INVALID_PERMIT",open_seal,self.key,"durable",json.dumps(b),tag)
    def test_old_blob_corruption_blocks_publish(self):
        self.seed();r=self.request(self.raw("INSERT",2,0,b"X"),b"X");s=self.send(r,stage_id="x")
        with self.g.db(True) as c:c.execute("UPDATE blobs SET data=? WHERE id=?",(b"ZBCDEFGH",sha(b"ABCDEFGH")))
        self.fault("HASH_MISMATCH",self.send,r,stage_id="x",final_token=s["token"])
        self.assertEqual(self.g.status(r[0]["operation_id"])["status"],"UNKNOWN")
    def test_cache_copy_and_new_transaction_integrity(self):
        m=self.seed()
        with self.g.db() as c:
            p=CachedPort(c);a=p.get(m["root"]);a["extent"]["length"]=1
            self.assertEqual(p.get(m["root"])["extent"]["length"],8);self.assertEqual(p.hits,1)
        with self.g.db(True) as c:c.execute("UPDATE nodes SET body=? WHERE id=?",(b"{}",m["root"]))
        with self.g.db() as c:self.fault("HASH_MISMATCH",CachedPort(c).get,m["root"])
    def test_benchmark(self):
        payload=bytes(range(256))*4096;self.seed(payload);expected=payload
        for j in range(32,0,-1):
            off=j*16384;self.send(self.request(self.raw("DELETE",off,1)));expected=expected[:off]+expected[off+1:]
        samples={"baseline":[],"fast":[]}
        for j in range(12):
            mode=(j%2)==1
            result=self.send(self.request(self.raw("READ",200000,4096)),compact=mode,cache_nodes=mode)
            self.assertEqual(result["data"],expected[200000:204096]);self.assertEqual(result["metrics"]["compact"],mode)
            samples["fast" if mode else "baseline"].append(result["metrics"]["elapsed_ns"]/1e6)
        print("ABCFG_BENCH",json.dumps(dict(samples=samples,median_ms={k:statistics.median(v) for k,v in samples.items()},bytes=4096,leaves=33),sort_keys=True),flush=True)
if __name__=="__main__":unittest.main()
