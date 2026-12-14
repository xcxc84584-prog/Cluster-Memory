"""APM sealed integration, bounded read optimisation and security regression."""
import hashlib,secrets,tempfile,unittest,copy,json,time
from common import Fault
from linker.managed_wire import digest
from linker.abc_apm_fixture import run,configure,fixture_takeover
from plugins.G.managed_apm import APMStore
def sha(b):return hashlib.sha256(b).hexdigest()
class Integration(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.path=t.name;self.key=secrets.token_bytes(32)
        self.g=APMStore(t.name,self.key);self.i=0
        self.g.fixture_session("S","F","a","s","1111",True)
    def raw(self,op,p=0,d=0,data=b"",anchor=None):
        self.i+=1;m=None if op=="CREATE" else self.g.inspect("S","F")
        if m:
            a=anchor or m
            def x(n):return dict(S="S",F="F",L=1,W=n+1,V=a["V"])
            target=dict(kind="coordinate_range",start=x(p),end=x(p+d))
        else:target=dict(kind="filename",storage="S",name="F",scope="whole")
        r=dict(contract_version="abc-command/2",operation_id="op-"+str(self.i),operation=op,target=target,location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if m:r.update(expected_current_revision=m["V"],expected_iteration=m["I"])
        if data:r["data_ref"]=dict(id="data",bytes=len(data),sha256=sha(data),encoding="binary")
        return r
    def request(self,raw,data=b"",actor="a"):
        return (raw,self.g.fixture_request(actor,"s",raw,100),data,self.g.fixture_source(actor,"s",raw,data,"generated",100) if data else None)
    def send(self,req,**kw):return run(self.g,"a","s",*req,**kw)
    def seed(self,b=b"ABCDEFGH"):return self.send(self.request(self.raw("CREATE",data=b),b))["manifest"]
    def read(self,p=0,n=None):
        return self.send(self.request(self.raw("READ",p,self.g.inspect("S","F")["size"] if n is None else n)))
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def test_seal_reopen_publish(self):
        a=self.seed();r=self.request(self.raw("UPDATE",2,2,b"xy"),b"xy")
        st=self.send(r,stage_id="stage")
        self.assertEqual(st["metrics"]["planner_calls"],1);self.assertEqual(self.g.inspect("S","F"),a)
        self.fault("OPERATION_CONFLICT",self.send,r)
        self.g=APMStore(self.path,self.key)
        again=self.send(r,stage_id="stage");self.assertEqual(again["stage_digest"],st["stage_digest"]);self.assertEqual(again["metrics"]["planner_calls"],0)
        result=self.send(r,stage_id="stage",final_token=st["token"])
        self.assertEqual(result["metrics"]["planner_calls"],0);self.assertEqual(self.read()["data"],b"ABxyEFGH")
        self.assertEqual(self.g.fixture_record("S","F",2)["rows"][0]["permission"],"1101_agent")
        self.assertEqual(self.g.fixture_stage_status("stage","a","s",100)["state"],"COMMITTED")
        self.fault("REPLAY",self.send,r,stage_id="stage",final_token=st["token"])
    def test_takeover_and_cap_change(self):
        self.seed();r=self.request(self.raw("UPDATE",2,2,b"xy"),b"xy");s=self.send(r,stage_id="stage")
        fixture_takeover(self.g,"S","F",1,2,4,"1111_auto")
        self.fault("VERSION_CONFLICT",self.send,r,stage_id="stage",final_token=s["token"])
        self.assertEqual(self.g.status(r[0]["operation_id"])["status"],"UNKNOWN")
        self.assertEqual(self.g.fixture_stage_status("stage","a","s",100)["state"],"SEALED")
    def test_wrong_token_competing_origin_and_cas(self):
        self.seed()
        a=self.request(self.raw("INSERT",2,0,b"X"),b"X");b=self.request(self.raw("INSERT",2,0,b"Y"),b"Y")
        sa=self.send(a,stage_id="a");sb=self.send(b,stage_id="b")
        self.fault("INVALID_PERMIT",self.send,b,stage_id="b",final_token=sa["token"])
        self.fault("ACCESS_DENIED",self.g.fixture_stage_status,"a","b","s",100)
        self.fault("ACCESS_DENIED",self.send,a,stage_id="other")
        m=self.send(a,stage_id="a",final_token=sa["token"])["manifest"]
        self.assertEqual(m["next_origin"],4)
        self.fault("VERSION_CONFLICT",self.send,b,stage_id="b",final_token=sb["token"])
        self.assertEqual(self.read()["data"],b"ABXCDEFGH")
    def test_rollback_and_corrupt_candidate(self):
        before=self.seed();a=self.request(self.raw("INSERT",2,0,b"X"),b"X")
        def crash(_):raise RuntimeError("injected")
        with self.assertRaises(RuntimeError):self.send(a,stage_id="a",hook=crash)
        self.fault("ACCESS_DENIED",self.g.fixture_stage_status,"a","a","s",100)
        s=self.send(a,stage_id="a")
        with self.assertRaises(RuntimeError):self.send(a,stage_id="a",final_token=s["token"],hook=crash)
        self.assertEqual(self.g.inspect("S","F"),before)
        self.assertEqual(self.g.fixture_stage_status("a","a","s",100)["state"],"SEALED")
        with self.g.db(True) as c:
            row=c.execute("SELECT body FROM apm_stage WHERE id='a'").fetchone()
            obj=json.loads(row[0]);obj["candidate"]["size"]+=1
            c.execute("UPDATE apm_stage SET body=?,seal=? WHERE id='a'",(json.dumps(obj),digest(obj)))
        self.fault("INVALID_PERMIT",self.send,a,stage_id="a",final_token=s["token"])
        self.assertEqual(self.g.inspect("S","F"),before)
    def test_expired_and_x(self):
        self.seed();r=self.request(self.raw("INSERT",2,0,b"X"),b"X");s=self.send(r,stage_id="stage")
        self.fault("PERMIT_EXPIRED",self.send,r,stage_id="stage",final_token=s["token"],now=130)
        raw=dict(S="S",F="F",origin=1,start=0,end=8,permission="1111_agent",P=self.g.inspect("S","F")["P"])
        self.fault("ACCESS_DENIED",configure,self.g,"a","s",raw,self.g.fixture_request("a","s",raw,100))
        self.assertEqual(self.g.fixture_stage_status("stage","a","s",220)["state"],"EXPIRED")
    def test_fragmented_read_fetch_reduction(self):
        payload=bytes(range(256))*4096;self.seed(payload);expected=payload
        for p in range(16,0,-1):
            off=p*32768;self.send(self.request(self.raw("DELETE",off,1)));expected=expected[:off]+expected[off+1:]
        r=self.read();self.assertEqual(r["data"],expected)
        m=r["metrics"];self.assertEqual(m["extent_count"],17);self.assertEqual(m["blob_fetches"],1)
        print("APM_READ_METRICS",json.dumps(m,sort_keys=True),"bytes",len(expected),flush=True)
if __name__=="__main__":unittest.main()
