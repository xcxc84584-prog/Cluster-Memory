"""Real CLI preparation/normalization and English trace-linked audit."""
import base64,hashlib,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from common import call,Fault
import security_client as auth
ROOT=Path(__file__).resolve().parents[1]
class LiveA(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.env=dict(os.environ,CM_HOME=str(self.root/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
    def cmd(self,*args,body=None,ok=True):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=self.env,input=None if body is None else json.dumps(body),text=True,capture_output=True,encoding="utf8",timeout=90)
        x=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,x,p.stderr))
        return x["result"] if ok else x
    def fields(self,op):
        point=dict(S="S",F="F",L=1,W=1,V="a"*64)
        target=dict(kind="filename",storage="S",name="F",scope="whole") if op=="CREATE" else dict(kind="coordinate",point=point)
        return ["--operation",op,"--operation-id","op-"+op,"--target",json.dumps(target),"--location-code","00"]
    def test_prepare_all_crud_without_authority(self):
        data=self.root/"input.txt";data.write_bytes(b"hello")
        for op in ("CREATE","READ","UPDATE","DELETE","INSERT"):
            args=self.fields(op)
            if op in ("CREATE","UPDATE","INSERT"):args+=["--data-file",str(data)]
            a=self.cmd("a","prepare",*args)
            self.assertFalse(a["executed"]);self.assertFalse(a["commit_authorized"]);self.assertEqual(a["authorization"],"NOT_EVALUATED")
            self.assertEqual(a["audit_state"],"NOT_INITIALIZED")
            if op in ("CREATE","UPDATE","INSERT"):
                self.assertEqual(a["request"]["command"]["data_ref"]["sha256"],hashlib.sha256(b"hello").hexdigest())
            b=self.cmd("a","normalize","--stdin",body=a["request"])
            self.assertEqual(a["request"],b["request"]);self.assertEqual(a["command_fingerprint"],b["command_fingerprint"])
    def test_audit_and_field_error(self):
        self.cmd("init","--root",str(self.root))
        x=self.cmd("a","prepare",*self.fields("READ"));self.assertEqual(x["audit_state"],"SAVED")
        data=self.root/"input.txt";data.write_bytes(b"secret payload")
        a=self.cmd("a","prepare",*self.fields("UPDATE"),"--data-file",str(data))
        a["request"]["command"]["data_ref"]["sha256"]="0"*64
        e=self.cmd("a","normalize","--stdin",body=a["request"],ok=False)
        self.assertEqual(e["code"],"HASH_MISMATCH")
        d=e["error"];self.assertEqual(d["location"]["task"],"A_T002");self.assertEqual(d["location"]["field"],"command.data_ref.sha256")
        self.assertEqual(d["http_status"],409)
        logs=self.cmd("log","--plugin","A","--limit","10")["events"]
        self.assertTrue(any(x.get("trace_id")==d["trace_id"] and x.get("code")=="HASH_MISMATCH" for x in logs))
        self.assertNotIn("secret payload",json.dumps(logs))
        self.assertEqual(self.cmd("help","describe","a","prepare")["owner"],"A")
        self.assertEqual(self.cmd("help","explain","AUDIT_UNAVAILABLE")["http_status"],503)
    def test_signed_structural_route_is_not_execution(self):
        self.cmd("init")
        with patch.dict(os.environ,self.env):
            with self.assertRaises(Fault) as e:call("A","command.prepare",{},session=auth.session())
            self.assertEqual(e.exception.code,"ACCESS_DENIED")
if __name__=="__main__":unittest.main()
