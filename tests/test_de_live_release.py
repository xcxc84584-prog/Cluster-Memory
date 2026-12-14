import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from common import call,Fault
import security_client as auth
from test_de_fg_mount import doc,FMT
ROOT=Path(__file__).resolve().parents[1]
class Live(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.base=Path(t.name);self.root=self.base/"allowed";self.root.mkdir()
        self.env=dict(os.environ,CM_HOME=str(self.base/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        self.tag=self.root/"tag.json";self.tag.write_text(json.dumps(doc()),encoding="utf8")
        self.grammar=self.root/"grammar.json";self.grammar.write_text(json.dumps(doc("grammar")),encoding="utf8")
    def cmd(self,*args,ok=True):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=self.env,text=True,capture_output=True,timeout=90)
        x=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,x,p.stderr))
        return x["result"] if ok else x["code"]
    def init(self,*args):
        self.cmd("init","--root",str(self.root),*args)
        self.cmd("g","space","mount","--id","tag","--source",str(self.tag))
        self.cmd("g","space","mount","--id","grammar","--source",str(self.grammar))
        self.cmd("f","function","bind","--format",FMT,"--function","utf8@1.0.0","--coordinate-version","unicode-codepoint/1")
    def read(self,component="d",id="tag",*args,ok=True):
        return self.cmd(component,"list","inspect","--id",id,"--format",FMT,*args,ok=ok)
    def test_both_types_and_pins(self):
        self.init("--external-lists","--activity-certificates")
        self.cmd("auth","open","--rwxd","1000")
        a=self.read();self.assertEqual(a["document"]["kind"],"tag")
        self.assertFalse(a["actionable"]);self.assertEqual(a["target_identity"],"NOT_VERIFIED")
        self.assertEqual(self.read("e","grammar")["document"]["kind"],"grammar")
        self.assertEqual(self.read("d","tag","--expected-sha256",a["source"]["sha256"])["source"],a["source"])
        self.assertEqual(self.read("e","tag",ok=False),"INVALID_REQUEST")
        self.tag.write_text(json.dumps(doc(w=4)),encoding="utf8")
        self.assertEqual(self.read("d","tag","--expected-sha256",a["source"]["sha256"],ok=False),"REVISION_CHANGED")
        self.cmd("auth","revoke");self.assertEqual(self.read(ok=False),"SESSION_REVOKED")
    def test_owner_disabled(self):
        self.init();self.assertEqual(self.read(ok=False),"FEATURE_DISABLED")
    def test_internal_children_not_public(self):
        self.init("--external-lists")
        with patch.dict(os.environ,self.env):
            for target,op,p in (("F","de.binding",dict(format_ref=FMT,coordinate_version="unicode-codepoint/1")),
                ("G","de.snapshot",dict(storage_id="tag",resource="",format_ref=FMT,include_data=True))):
                with self.assertRaises(Fault) as e:call(target,op,p,session=auth.session())
                self.assertEqual(e.exception.code,"ACCESS_DENIED")
    def test_binding_required(self):
        self.init("--external-lists")
        self.cmd("f","function","unbind","--format",FMT,"--coordinate-version","unicode-codepoint/1")
        self.assertEqual(self.read(ok=False),"NO_FUNCTION")
if __name__=="__main__":unittest.main()
