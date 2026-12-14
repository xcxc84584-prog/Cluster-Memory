"""Real C authority delegation on both platforms; native F/G location on Windows."""
import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from common import call,Fault,request
from security_wire import canonical,mac,unsigned
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import security_client as auth
ROOT=Path(__file__).resolve().parents[1]
FMT="builtin-local@1.0.0";CV="unicode-codepoint/1"
class Live(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.base=Path(t.name)
        self.root=self.base/"allowed";self.root.mkdir();self.source=self.root/"doc.txt";self.source.write_bytes(b"abc\ndef")
        self.env=dict(os.environ,CM_HOME=str(self.base/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        p=patch.dict(os.environ,self.env);p.start();self.addCleanup(p.stop)
        self.key=Ed25519PrivateKey.generate();self.pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
    def cmd(self,*args,ok=True):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=self.env,text=True,capture_output=True,timeout=110)
        x=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,x,p.stderr))
        return x["result"] if ok else x
    def init(self,*args):
        self.cmd("init","--root",str(self.root),"--owner-policy-public-key",self.pub,*args)
    def setup_mount(self):
        self.cmd("g","space","mount","--id","text","--source",str(self.source))
        return self.cmd("f","function","bind","--format",FMT,"--function","utf8@1.0.0","--coordinate-version",CV)
    def payload(self):return dict(storage_id="text",resource="",format_ref=FMT,coordinate_version=CV,address=0)
    def signed(self,target,op,p):
        r=request(target,op,p);s=auth.session();r["auth"]={"session_id":s["session_id"],"tag":mac(s["secret"],{"session_id":s["session_id"],"request":r})};return r
    def fault(self,code,fn,*a,**k):
        with self.assertRaises(Fault) as e:fn(*a,**k)
        self.assertEqual(e.exception.code,code)
    def cli_locate(self,*args,ok=True):
        return self.cmd("c","calculate","--id","text","--format",FMT,"--coordinate-version",CV,"--address","0",*args,ok=ok)
    def owner_rules(self,rows):
        d=call("B","ui.descriptor",{})
        p=dict(contract="b-owner-policy/1",state_id=d["state_id"],expected_policy_version=d["policy_version"],action="replace",rules=rows)
        p["signature"]=self.key.sign(canonical(p)).hex()
        call("B","ui.replace",p);self.cmd("auth","open","--rwxd","1000")
    def test_disabled_and_discovery(self):
        self.init()
        self.assertEqual(self.cli_locate(ok=False)["code"],"FEATURE_DISABLED")
        self.assertEqual(self.cmd("help","describe","c","calculate")["owner"],"C")
    def test_exact_child_and_replay(self):
        self.init("--locator","--activity-certificates");self.cmd("auth","open","--rwxd","1000")
        r=self.signed("C","locate.calculate",self.payload());sid=r["auth"]["session_id"]
        grant=call("MainCore","auth.validate",{"request":r});self.assertEqual(grant["rwxd"],"1000")
        args=dict(session_id=sid,parent=r)
        child=call("MainCore","auth.c.delegate",args)["request"]
        self.assertEqual((child["target"],child["operation"],child["payload"]),("F","calculate",self.payload()))
        self.fault("ACCESS_DENIED",call,"MainCore","auth.c.delegate",args)
        bad=json.loads(json.dumps(child));bad["payload"]["storage_id"]="other"
        bad["auth"]["tag"]=mac(auth.session()["secret"],{"session_id":sid,"request":unsigned(bad)})
        self.fault("ACCESS_DENIED",call,"MainCore","auth.validate",{"request":bad})
        self.assertEqual(call("MainCore","auth.validate",{"request":child})["rwxd"],"1000")
        self.fault("REPLAY_DENIED",call,"MainCore","auth.validate",{"request":child})
        self.fault("ACCESS_DENIED",call,"MainCore","auth.check",dict(session_id=sid,request_id=child["request_id"],trace_id=child["trace_id"],operation="calculate",rwxd="0100"))
        self.cmd("auth","revoke")
        self.fault("SESSION_REVOKED",call,"MainCore","auth.check",dict(session_id=sid,request_id=r["request_id"],trace_id=r["trace_id"],operation=r["operation"],rwxd="1000"))
    def test_owner_denies_c_and_f_child(self):
        self.init("--locator")
        self.owner_rules([dict(target="C",operation="locate.calculate",permission="0000_auto")])
        e=self.cli_locate(ok=False);self.assertEqual(e["code"],"ACCESS_DENIED");self.assertEqual(e["error"]["location"]["component"],"B")
        self.owner_rules([dict(target="F",operation="calculate",permission="0000_auto")])
        r=self.signed("C","locate.calculate",self.payload());sid=r["auth"]["session_id"]
        call("MainCore","auth.validate",{"request":r})
        child=call("MainCore","auth.c.delegate",dict(session_id=sid,parent=r))["request"]
        self.fault("ACCESS_DENIED",call,"MainCore","auth.validate",{"request":child})
    @unittest.skipUnless(os.name=="nt","Native F/G source identity and locator are Windows-only")
    def test_real_point_roundtrip_and_stale_version(self):
        self.init("--locator");self.setup_mount();self.cmd("auth","open","--rwxd","1000")
        a=self.cli_locate();self.assertEqual(a["coordinate"]["L"],1);self.assertEqual(a["coordinate"]["W"],1)
        self.assertFalse(a["mutation_authorized"]);self.assertTrue(a["location_verified"])
        args=["c","reverse","--id","text","--format",FMT,"--coordinate-version",CV,"--binding-token",a["binding_token"],"--coordinate",json.dumps(a["coordinate"])]
        b=self.cmd(*args);self.assertEqual(b["address"],0)
        self.assertEqual(self.cli_locate("--expected-revision","0"*64,ok=False)["code"],"REVISION_CHANGED")
        self.source.write_bytes(b"changed longer source")
        self.assertEqual(self.cmd(*args,ok=False)["code"],"REVISION_CHANGED")
        self.owner_rules([dict(target="G",operation="resource.snapshot",permission="0000_auto")])
        self.assertEqual(self.cli_locate(ok=False)["code"],"ACCESS_DENIED")
if __name__=="__main__":unittest.main()
