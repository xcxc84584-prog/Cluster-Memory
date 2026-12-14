"""APM real fixture CRUD, exhaustive 16 masks, takeover and provenance tests."""
import hashlib,secrets,tempfile,unittest,copy,threading
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.abc_apm_fixture import run,configure,fixture_takeover,fixture_gap
from linker.abc_isolated_fixture import call
from plugins.G.managed_apm import APMStore
from plugins.B.tasks.B_T006 import initial,transition,evaluate
def sha(b):return hashlib.sha256(b).hexdigest()
class APM(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.path=t.name;self.key=secrets.token_bytes(32);self.g=APMStore(t.name,self.key);self.i=0
    def rid(self):self.i+=1;return "op-"+str(self.i)
    def raw(self,f,op,p=0,d=0,data=b"",anchor=None):
        t=dict(kind="filename",storage="S",name=f,scope="whole") if op=="CREATE" else None
        if op!="CREATE":
            m=self.g.inspect("S",f);a=anchor or m
            def x(n):return dict(S="S",F=f,L=1,W=n+1,V=a["V"])
            t=dict(kind="coordinate_range",start=x(p),end=x(p+d))
        r=dict(contract_version="abc-command/2",operation_id=self.rid(),operation=op,target=t,location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        if op!="CREATE":r.update(expected_current_revision=m["V"],expected_iteration=m["I"])
        if data:r["data_ref"]=dict(id="data",bytes=len(data),sha256=sha(data),encoding="binary")
        return r
    def execute(self,r,data=b"",actor="a",session="s",source="generated",hook=None,dispatch=None):
        token=self.g.fixture_request(actor,session,r,100)
        proof=self.g.fixture_source(actor,session,r,data,source,100) if data else None
        return run(self.g,actor,session,r,token,data,proof,100,hook,dispatch)
    def seed(self,f="F",data=b"ABCD",source="generated",actor="a",cap="1111"):
        self.g.fixture_session("S",f,actor,"s",cap,True)
        return self.execute(self.raw(f,"CREATE",data=data),data,actor=actor,source=source)["manifest"]
    def cfg(self,f,permission,o=1,a=0,b=4,actor="a",epoch=None):
        m=self.g.inspect("S",f);r=dict(S="S",F=f,origin=o,start=a,end=b,permission=permission,P=m["P"] if epoch is None else epoch)
        return configure(self.g,actor,"s",r,self.g.fixture_request(actor,"s",r,100),100)
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def read(self,f,p=0,d=None,actor="a"):
        if d is None:d=self.g.inspect("S",f)["size"]
        return self.execute(self.raw(f,"READ",p,d),actor=actor)["data"]
    def test_all_16_masks_crud(self):
        cases=0
        for i in range(16):
            mask=f"{i:04b}"
            f="create"+str(i);self.g.fixture_session("S",f,"a","s",mask,True)
            r=self.raw(f,"CREATE",data=b"ABCD")
            if i&4:self.execute(r,b"ABCD")
            else:self.fault("ACCESS_DENIED",self.execute,r,b"ABCD")
            cases+=1
            for op,need,p,d,b,want in (("READ",8,0,4,b"",b"ABCD"),("INSERT",4,2,0,b"X",b"ABXCD"),("UPDATE",5,1,2,b"X",b"AXD"),("DELETE",1,1,2,b"",b"AD")):
                f=op+str(i);self.seed(f)
                if i&2:
                    before=self.g.inspect("S",f)
                    self.fault("ACCESS_DENIED",self.cfg,f,mask+"_agent")
                    self.assertEqual(self.g.inspect("S",f),before)
                    cases+=1;continue
                self.cfg(f,mask+"_agent")
                before=self.g.inspect("S",f)
                r=self.raw(f,op,p,d,b)
                if i&need==need:
                    res=self.execute(r,b)
                    if op=="READ":self.assertEqual(res["data"],want)
                    else:
                        # Restore read bit on surviving generated origins to check actual bytes.
                        self.cfg(f,"1101_agent")
                        self.assertEqual(self.read(f),want)
                else:
                    self.fault("ACCESS_DENIED",self.execute,r,b)
                    self.assertEqual(self.g.inspect("S",f),before)
                    self.cfg(f,"1101_agent");self.assertEqual(self.read(f),b"ABCD")
                cases+=1
        print("APM_MATRIX",cases,"48 CRUD + 32 rejected X configurations",flush=True);self.assertEqual(cases,80)
    def test_all_mask_transitions(self):
        for a in range(16):
            for b in range(16):
                # Also test legacy records created before the default X restriction.
                rows=[dict(start=0,end=4,permission=f"{a:04b}_agent",taken=False)]
                if b&2:
                    self.fault("ACCESS_DENIED",transition,rows,4,0,4,f"{b:04b}_agent","a","a")
                else:
                    r=transition(rows,4,0,4,f"{b:04b}_agent","a","a")
                    self.assertEqual(r[0]["permission"],f"{b:04b}_agent")
        self.seed();p=self.cfg("F","0000_agent");self.assertEqual(self.cfg("F","1101_agent"),p+1)
        self.assertEqual(self.read("F"),b"ABCD")
    def test_partial_takeover_and_pending(self):
        self.seed();old=self.g.inspect("S","F");p=fixture_takeover(self.g,"S","F",1,1,3,"1000_allow")
        rec=self.g.fixture_record("S","F",1)
        self.assertEqual([(r["start"],r["end"],r["permission"]) for r in rec["rows"]],[(0,1,"1101_agent"),(1,3,"1000_allow"),(3,4,"1101_agent")])
        self.assertEqual(p,old["P"]+1);self.assertEqual(self.g.inspect("S","F")["V"],old["V"])
        self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent")
        self.fault("APPROVAL_REQUIRED",self.read,"F",1,2)
        self.assertEqual(self.read("F",0,1),b"A")
        fixture_takeover(self.g,"S","F",1,1,3,"1000_auto");self.assertEqual(self.read("F"),b"ABCD")
        fixture_takeover(self.g,"S","F",1,1,3,"0000_allow")
        self.fault("ACCESS_DENIED",self.read,"F",1,2)
        self.g=APMStore(self.path,self.key);self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent",1,1,3)
    def test_external_and_other_agent(self):
        self.seed("E",source="external");self.fault("ACCESS_DENIED",self.cfg,"E","1101_agent")
        self.fault("ACCESS_DENIED",self.read,"E")
        self.seed();self.g.fixture_session("S","F","b","s","1111")
        self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent",actor="b")
        self.fault("ACCESS_DENIED",self.read,"F",actor="b")
        self.assertEqual(self.read("F"),b"ABCD")
    def test_source_proof_and_replay(self):
        self.seed();r=self.raw("F","INSERT",2,0,b"X");tok=self.g.fixture_request("a","s",r,100)
        self.fault("ACCESS_DENIED",run,self.g,"a","s",r,tok,b"X")
        proof=self.g.fixture_source("a","s",r,b"X","external",100);bad=copy.deepcopy(proof);bad["body"]["source"]="generated"
        self.fault("INVALID_PERMIT",run,self.g,"a","s",r,tok,b"X",bad)
        res=run(self.g,"a","s",r,tok,b"X",proof)
        self.assertEqual(self.g.fixture_record("S","F",2)["rows"][0]["permission"],"0000_allow")
        self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent",2,0,1)
        self.fault("REPLAY",run,self.g,"a","s",r,tok,b"X",proof)
    def test_user_takeover_replacement_does_not_regrant(self):
        self.seed();fixture_takeover(self.g,"S","F",1,1,3,"1111_auto")
        r=self.raw("F","UPDATE",1,2,b"xy")
        self.fault("ACCESS_DENIED",self.execute,r,b"xy")
        fixture_gap(self.g,"S","F",1,"0100_auto")
        self.execute(self.raw("F","UPDATE",1,2,b"xy"),b"xy")
        self.assertEqual(self.g.fixture_record("S","F",2)["rows"][0]["permission"],"0000_allow")
        self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent",2,0,2)
    def test_session_ceiling_and_stale(self):
        self.seed();old=self.g.inspect("S","F");self.g.fixture_session("S","F","a","s","1000")
        self.cfg("F","1101_agent");self.fault("ACCESS_DENIED",self.execute,self.raw("F","DELETE",0,1))
        self.fault("VERSION_CONFLICT",self.cfg,"F","1101_agent",epoch=old["P"])
        self.assertEqual(self.read("F"),b"ABCD")
    def test_atomic_rollback(self):
        self.seed();before=self.g.inspect("S","F");r=self.raw("F","INSERT",2,0,b"X")
        def fail(_):raise RuntimeError("injected")
        with self.assertRaises(RuntimeError):self.execute(r,b"X",hook=fail)
        self.assertEqual(self.g.inspect("S","F"),before)
        self.fault("MAPPING_UNAVAILABLE",self.g.fixture_record,"S","F",2)
        self.execute(r,b"X");self.assertEqual(self.read("F"),b"ABXCD")
    def test_takeover_serializes(self):
        self.seed();entered=threading.Event();started=threading.Event()
        r=self.raw("F","UPDATE",1,1,b"X")
        def hook(_):entered.set();self.assertTrue(started.wait(1))
        def takeover():
            self.assertTrue(entered.wait(3));started.set()
            return fixture_takeover(self.g,"S","F",2,0,1,"1000_allow")
        with ThreadPoolExecutor(2) as pool:
            a=pool.submit(self.execute,r,b"X",hook=hook);b=pool.submit(takeover)
            m=a.result(timeout=5)["manifest"];self.assertEqual(b.result(timeout=5),m["P"]+1)
        self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent",2,0,1)
        self.fault("APPROVAL_REQUIRED",self.read,"F",1,1)
    def test_isolated_a_c(self):
        self.seed();r=self.raw("F","UPDATE",1,2,b"X")
        self.execute(r,b"X",dispatch=call);self.assertEqual(self.read("F"),b"AXD")
    def test_empty_create_and_insert(self):
        self.g.fixture_session("S","F","a","s","1111",True)
        raw=self.raw("F","CREATE")
        token=self.g.fixture_request("a","s",raw,100)
        proof=self.g.fixture_source("a","s",raw,b"","generated",100)
        m=run(self.g,"a","s",raw,token,b"",proof)["manifest"]
        self.assertEqual(m["size"],0)
        self.execute(self.raw("F","INSERT",0,0,b"X"),b"X")
        self.assertEqual(self.read("F"),b"X")
    def test_historical_survivors_and_user_takeover(self):
        a=self.seed();self.execute(self.raw("F","INSERT",2,0,b"X"),b"X")
        r=self.raw("F","READ",0,4,anchor=a);r["location_code"]="11"
        self.assertEqual(self.execute(r)["data"],b"ABCD")
        fixture_takeover(self.g,"S","F",1,1,2,"1000_allow")
        self.fault("APPROVAL_REQUIRED",self.execute,r)
        z=self.raw("F","DELETE",0,4,anchor=a);z["location_code"]="11"
        self.fault("ACCESS_DENIED",self.execute,z)
        fixture_takeover(self.g,"S","F",1,1,2,"0001_auto")
        self.execute(z);self.assertEqual(self.read("F"),b"X")
        self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent",1,1,2)
    def test_preissued_request_rechecks_user_policy(self):
        self.seed();raw=self.raw("F","READ",0,4)
        token=self.g.fixture_request("a","s",raw,100)
        fixture_takeover(self.g,"S","F",1,0,4,"0000_auto")
        self.fault("ACCESS_DENIED",run,self.g,"a","s",raw,token)
        self.fault("ACCESS_DENIED",self.cfg,"F","1101_agent")
    def test_malformed_source_and_read_payload(self):
        self.seed();raw=self.raw("F","INSERT",2,0,b"X");token=self.g.fixture_request("a","s",raw,100)
        self.fault("ACCESS_DENIED",run,self.g,"a","s",raw,token,b"X",{})
        raw=self.raw("F","READ",0,4);token=self.g.fixture_request("a","s",raw,100)
        self.fault("INVALID_REQUEST",run,self.g,"a","s",raw,token,b"unexpected")
    def test_agent_x_cap_and_legacy(self):
        self.seed()
        self.assertEqual(self.g.fixture_record("S","F",1)["rows"][0]["permission"],"1101_agent")
        before=self.g.inspect("S","F")
        for i in range(16):
            if i&2:self.fault("ACCESS_DENIED",self.cfg,"F",f"{i:04b}_agent")
        self.assertEqual(self.g.inspect("S","F"),before)
        self.fault("ACCESS_DENIED",initial,4,"1111_agent")
        legacy=[dict(start=0,end=4,permission="1111_agent",taken=False)]
        for i in range(16):
            need=f"{i:04b}"
            self.assertEqual(evaluate(legacy,4,0,4,need,"1111","a","a"),"DENIED" if i&2 else "ELIGIBLE")
        self.assertEqual(evaluate(legacy,4,0,4,"0100","1000","a","a"),"DENIED")
        for perm,decision in (("1111_auto","ELIGIBLE"),("0010_allow","PENDING")):
            taken=transition(legacy,4,0,4,perm,"user","a",True)
            self.assertEqual(evaluate(taken,4,0,4,"0010","1111","a","a"),decision)
            self.fault("ACCESS_DENIED",transition,taken,4,0,4,"1101_agent","a","a")
        raw=self.raw("F","READ",0,4);raw["operation"]="EXECUTE"
        self.fault("UNSUPPORTED_OPERATION",self.execute,raw)
if __name__=="__main__":unittest.main()
