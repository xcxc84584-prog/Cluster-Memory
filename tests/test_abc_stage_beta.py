"""Beta admission and final-time regression; temporary state only.
No real CM_HOME database or user grants touched.
"""
import base64,hashlib,json,os,secrets,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from common import ROOT,Fault,call
from linker.abc_apm_fixture import run,configure,fixture_takeover
from linker.abc_snapshot_pipeline import SnapshotStore
from plugins.B.tasks.B_T006 import transition
import security_client as auth
class BetaTests(unittest.TestCase):
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def test_final_expiry_rolls_back(self):
        from test_abc_stage_snapshot import SnapshotTests
        x=SnapshotTests();x.setUp();self.addCleanup(x.doCleanups)
        m=x.seed();r=x.raw(m,"UPDATE",1,1,b"X");g=x.g
        token=g.fixture_request("a","s",r,100);source=g.fixture_source("a","s",r,b"X","generated",100)
        clock=[100]
        def expire(phase):clock[0]=130
        self.fault("PERMIT_EXPIRED",run,g,"a","s",r,token,b"X",source,100,hook=expire,clock=lambda:clock[0])
        self.assertEqual(g.inspect("S","F"),m)
        self.assertEqual(g.status(r["operation_id"])["status"],"UNKNOWN")
        with g.db() as c:self.assertIsNone(c.execute("SELECT 1 FROM fixture_nonce WHERE nonce=?",(token["body"]["nonce"],)).fetchone())
        clock[0]=100
        self.fault("PERMIT_EXPIRED",run,g,"a","s",r,token,b"X",source,100,hook=expire,stage_id="seal",clock=lambda:clock[0])
        clock[0]=100
        seal=run(g,"a","s",r,token,b"X",source,100,stage_id="seal",clock=lambda:clock[0])
        self.fault("PERMIT_EXPIRED",run,g,"a","s",r,token,b"X",source,100,hook=expire,stage_id="seal",final_token=seal["token"],clock=lambda:clock[0])
        self.assertEqual(g.fixture_stage_status("seal","a","s",100)["state"],"SEALED")
        self.assertEqual(g.inspect("S","F"),m)
    def test_configuration_expiry(self):
        from test_abc_stage_snapshot import SnapshotTests
        x=SnapshotTests();x.setUp();self.addCleanup(x.doCleanups)
        m=x.seed();g=x.g;t=[100]
        r=dict(S="S",F="F",origin=1,start=0,end=8,permission="1000_agent",P=m["P"])
        def slow(*a,**kw):t[0]=130;return transition(*a,**kw)
        self.fault("PERMIT_EXPIRED",g.configure,"a","s",r,g.fixture_request("a","s",r,100),slow,100,lambda:t[0])
        self.assertEqual(g.inspect("S","F"),m)
        self.assertEqual(g.fixture_record("S","F",1)["rows"][0]["permission"],"1101_agent")
    def test_signed_cli_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{"CM_HOME":tmp,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot"}):
            call("MainCore","init",{"roots":[],"hosts":[]})
            auth.enroll();auth.open_session("1000")
            disabled=dict(command={"operation":"READ"})
            self.fault("FEATURE_DISABLED",call,"MainCore","abc.execute",disabled,session=auth.session())
            # Trusted TEST ONLY provisioning. Not an Agent API or a user grant CLI.
            with closing(sqlite3.connect(Path(tmp)/"maincore.db")) as c, c:
                pol=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
                pol.update(abc_beta_enabled=True,max_rwxd="1101")
                c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(pol),))
            auth.open_session("1101");sess=auth.session();sid=sess["session_id"];actor=auth.identity(auth.key())[0]
            root=Path(tmp)/"abc-beta";root.mkdir();key=secrets.token_bytes(32);(root/"authority.key").write_bytes(key)
            g=SnapshotStore(root,key);g.fixture_session("S","F",actor,sid,"1101",True)
            data=b"ABCDEFGH"
            raw=dict(contract_version="abc-command/2",operation_id="seed",operation="CREATE",target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",data_ref=dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary"))
            m=run(g,actor,sid,raw,g.fixture_request(actor,sid,raw,100),data,g.fixture_source(actor,sid,raw,data,"generated",100))["manifest"]
            def point(w):return dict(S="S",F="F",L=1,W=w,V=m["V"])
            read=dict(raw,operation_id="read",operation="READ",target=dict(kind="coordinate_range",start=point(1),end=point(5)),expected_current_revision=m["V"],expected_iteration=m["I"]);read.pop("data_ref")
            req={"command":read}
            self.fault("AUTH_REQUIRED",call,"MainCore","abc.execute",req)
            p=subprocess.run([sys.executable,"cm.py","abc","execute","--stdin"],cwd=ROOT,input=json.dumps(req).encode("ascii"),capture_output=True,timeout=60)
            self.assertEqual(p.returncode,0,p.stdout.decode("utf-8",errors="replace"));self.assertEqual(base64.b64decode(json.loads(p.stdout)["result"]["data"]),b"ABCD")
            from linker.abc_beta_mcp import abc_execute
            self.assertEqual(base64.b64decode(abc_execute(read)["data"]),b"ABCD")
            wrong=dict(read,operation="UPDATE",operation_id="bad-payload",data_ref=dict(id="d",bytes=1,sha256=hashlib.sha256(b"X").hexdigest(),encoding="binary"))
            self.fault("HASH_MISMATCH",call,"MainCore","abc.execute",{"command":wrong,"data":base64.b64encode(b"Y").decode("ascii")},session=sess)
            self.assertEqual(g.inspect("S","F"),m)
            fixture_takeover(g,"S","F",1,0,4,"0000_auto")
            self.fault("ACCESS_DENIED",call,"MainCore","abc.execute",req,session=sess)
            # Synthetic quota fixture only: no network traffic or live state.
            with closing(sqlite3.connect(Path(tmp)/"maincore.db")) as c, c:
                import time
                n=c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]
                c.executemany("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",((sid,secrets.token_hex(16),"quota-fixture","abc.execute",time.time()+60) for _ in range(4096-n)))
            self.fault("RESOURCE_LIMIT",call,"MainCore","abc.execute",req,session=sess)
            auth.revoke()
            self.fault("SESSION_REVOKED",call,"MainCore","abc.execute",req,session=sess)
    def test_snapshot_hash_reuse_and_budget(self):
        from test_abc_stage_snapshot import SnapshotTests
        x=SnapshotTests();x.setUp();self.addCleanup(x.doCleanups)
        m=x.seed();r=x.raw(m,"INSERT",2,0,b"X")
        v=run(x.g,"a","s",r,x.g.fixture_request("a","s",r,100),b"X",x.g.fixture_source("a","s",r,b"X","generated",100))["manifest"]
        r=x.raw(v,n=9);out=x.snap(r)
        self.assertEqual(out["data"],b"ABXCDEFGH")
        self.assertEqual(out["metrics"]["blob_fetches"],3)
        self.assertEqual(out["metrics"]["blob_hash_verifications"],2)
        x.g._snapshot_read_limit=4
        self.fault("RESOURCE_LIMIT",x.snap,x.raw(v,n=9))
if __name__=="__main__":unittest.main()
