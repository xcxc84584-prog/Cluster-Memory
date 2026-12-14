import hashlib,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from common import Fault
from security_wire import canonical
from plugins.CLIHelp import registry as r,revision as v,guidance
ROOT=Path(__file__).resolve().parents[1]
class Versions(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        p=patch.dict(os.environ,{"CM_HOME":t.name});p.start();self.addCleanup(p.stop)
    def item(self,path,args=()):
        return dict(command=path,owner="G",availability="registered",arguments=list(args))
    def snap(self,*items,replacements=()):
        return dict(schema="cli-catalog/1",commands=[self.item("init"),self.item("help"),*items],replacements=list(replacements))
    def fault(self,code,fn):
        with self.assertRaises(Fault) as e:fn()
        self.assertEqual(e.exception.code,code)
    def test_diff_pin_and_removed(self):
        with r.db() as c:
            r.sync(c,self.snap(self.item("g old",[dict(name="id",required=False)])));c.commit()
            a=r.describe(c,"g old");self.assertEqual(v.check(c,{"command":"g old","fingerprint":a["fingerprint"]})["state"],"MATCH")
            r.sync(c,self.snap(self.item("g old",[dict(name="id",required=True),dict(name="count")])));c.commit()
            d=v.diff(c,dict(command="g old",from_revision=1))
            self.assertEqual(d["compatibility"],"REVIEW_REQUIRED")
            self.assertEqual(d["added_arguments"][0]["name"],"count")
            self.assertTrue(d["changed_arguments"][0]["after"]["required"])
            self.fault("COMMAND_VERSION_MISMATCH",lambda:v.check(c,{"command":"g old","fingerprint":a["fingerprint"]}))
            r.sync(c,self.snap(self.item("g new"),replacements=[dict(old="g old",new="g new",note="Explicit fixture rename")]));c.commit()
            self.assertEqual(v.resolve(c,{"command":"g old"})["replacement"],"g new")
            self.fault("COMMAND_REMOVED",lambda:r.describe(c,"g old"))
            self.assertEqual(v.diff(c,dict(command="g old",from_revision=2))["to_event"],"REMOVED")
    def test_replacement_fresh_install_and_atomic_invalid(self):
        with r.db() as c:
            s=self.snap(self.item("g new"),replacements=[dict(old="g old",new="g new",note="Explicit fixture rename")])
            r.sync(c,s);c.commit()
            self.assertEqual(v.resolve(c,{"command":"g old"})["state"],"REPLACED")
            self.fault("COMMAND_REMOVED",lambda:r.describe(c,"g old"))
            before=v.snapshot(c)["fingerprint"]
            bad=self.snap(self.item("g other"),replacements=[dict(old="g new",new="missing",note="bad")])
            self.fault("CATALOG_INVALID",lambda:r.sync(c,bad));c.rollback()
            self.assertEqual(v.snapshot(c)["fingerprint"],before)
            self.assertEqual(r.describe(c,"g new")["state"],"ACTIVE")
            self.fault("CATALOG_INVALID",lambda:r.sync(c,dict(s,catalog_fingerprint="0"*64)))
    def test_errors_cursor(self):
        a=guidance.errors({"prefix":"SESSION_","limit":2})
        b=guidance.errors({"prefix":"SESSION_","after":a["next_after"]})
        self.assertTrue(a["errors"] and b["errors"])
        self.assertFalse(set(x["code"] for x in a["errors"])&set(x["code"] for x in b["errors"]))
class CLI(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.env=dict(os.environ,CM_HOME=t.name,CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
    def cmd(self,*args,ok=True):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=self.env,text=True,capture_output=True,timeout=90)
        x=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,x,p.stderr))
        return x["result"] if ok else x
    def test_actual_cli(self):
        a=self.cmd("help","snapshot");b=self.cmd("help","snapshot")
        self.assertEqual(a["fingerprint"],b["fingerprint"]);self.assertEqual(a["signature_status"],"UNSIGNED")
        d=self.cmd("help","describe","g","native","read")
        self.assertEqual(self.cmd("help","check","g","native","read","--fingerprint",d["fingerprint"])["state"],"MATCH")
        self.assertEqual(self.cmd("help","check","g","native","read","--fingerprint","0"*64,ok=False)["code"],"COMMAND_VERSION_MISMATCH")
        self.assertEqual(self.cmd("help","diff","g","native","read","--from","1")["compatibility"],"IDENTICAL_DESCRIPTOR")
        self.assertEqual(self.cmd("help","resolve","g","native","read")["state"],"ACTIVE")
        self.assertEqual(self.cmd("g","native","read",ok=False)["code"],"CLI_REQUIRED_ARGUMENT")
        self.assertEqual(self.cmd("g","native","read","--id","x","--len","1",ok=False)["code"],"CLI_UNKNOWN_ARGUMENT")
        self.assertTrue(self.cmd("help","errors","--prefix","SESSION_")["errors"])
if __name__=="__main__":unittest.main()
