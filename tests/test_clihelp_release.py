import json,os,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from common import Fault
from plugins.CLIHelp import registry as r
from linker.cli_manifest import walk
from cm import build_parser
ROOT=Path(__file__).resolve().parents[1]
class Ledger(unittest.TestCase):
    def test_changes_remove_restore_and_unchanged(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t}):
            def item(path,extra=0):return dict(command=path,owner="G",availability="registered",arguments=[extra])
            def snap(*items):return dict(schema="cli-catalog/1",commands=[item("init"),item("help"),*items])
            with r.db() as c:
                a=r.sync(c,snap(item("g old")));c.commit()
                self.assertEqual(r.sync(c,snap(item("g old"))),a);c.commit()
                r.sync(c,snap(item("g old",1)));c.commit()
                r.sync(c,snap(item("g new")));c.commit()
                with self.assertRaises(Fault) as e:r.describe(c,"g old")
                self.assertEqual(e.exception.code,"COMMAND_REMOVED")
                self.assertEqual([x["event"] for x in r.history(c,{"command":"g old"})["history"]],["ADDED","CHANGED","REMOVED"])
                r.sync(c,snap(item("g old",1)));c.commit()
                self.assertEqual(r.describe(c,"g old")["revision"],4)
                self.assertEqual(r.changes(c,{"since":a})["changes"][-1]["event"],"REMOVED")
    def test_real_parser(self):
        d={x["command"]:x for x in walk(build_parser())}
        self.assertIn("help describe",d);self.assertIn("g native read",d)
        self.assertEqual(d["g native read"]["rwxd"],"1000")
        for name,need in (("revision","1000"),("create","0100"),("replace","0100"),("delete","0001"),("patch","0100")):
            self.assertEqual(d["g native "+name]["rwxd"],need)
        self.assertEqual(d["g native range"]["rwxd"],"1000")
        for name in ("d","e"):
            self.assertEqual(d[name+" list query"]["rwxd"],"1000")
            self.assertEqual(d[name+" list retrieve"]["rwxd"],"1000")
            self.assertEqual(d[name+" list reindex"]["rwxd"],"1100")
        self.assertEqual(d["c patch"]["rwxd"],"1100")
        self.assertIn("signed_external_policy",d["c patch"]["requires"])
        self.assertNotIn("diagnostic_read",d["g native patch"]["requires"])
        self.assertTrue(next(x for x in d["g native read"]["arguments"] if x["name"]=="id")["required"])
        self.assertTrue(d["abc execute"]["exclusive_groups"][0]["required"])
class CLI(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.env=dict(os.environ,CM_HOME=t.name,CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
    def cmd(self,*a,ok=True):
        q=subprocess.run([sys.executable,str(ROOT/"cm.py"),*a],env=self.env,cwd=ROOT,text=True,capture_output=True,timeout=90)
        x=json.loads(q.stdout);self.assertEqual(q.returncode==0,ok,(a,x,q.stderr))
        return x["result"] if ok else x["code"]
    def test_discovery_without_init(self):
        a=self.cmd("help","--json")
        self.assertTrue(a["commands"]);self.assertEqual(a["audit_state"],"NOT_INITIALIZED")
        d=self.cmd("help","describe","g","native","read");self.assertEqual(d["revision"],1)
        self.assertEqual(d["owner"],"G")
        self.assertEqual(self.cmd("help","component","D")["direct_cli"],True)
        self.assertEqual(self.cmd("help","describe","d","list","inspect")["availability"],"owner-gated-structural-inspection")
        self.assertEqual(self.cmd("help","capabilities")["initialized"],False)
        self.assertEqual(self.cmd("help","explain","ACCESS_DENIED")["auto_execute"],False)
        self.assertEqual(self.cmd("help","describe","g","absent",ok=False),"COMMAND_NOT_FOUND")
        self.assertEqual(self.cmd("g","native","read",ok=False),"CLI_REQUIRED_ARGUMENT")
        self.assertEqual(self.cmd("g","unknown",ok=False),"CLI_UNKNOWN_COMMAND")
    def test_observed_tombstone_in_cli_parser(self):
        self.cmd("help","list")
        from plugins.CLIHelp.registry import db,sync
        from linker.cli_manifest import dispatch
        from common import request
        with patch.dict(os.environ,{"CM_HOME":self.env["CM_HOME"]}):
            snapshot=dispatch(request("CLIManifest","catalog.snapshot",{}))
            snapshot.pop("catalog_fingerprint",None) # isolated simulated older catalog
            snapshot["commands"].append(dict(command="g old",owner="G",availability="registered",arguments=[]))
            with db() as c:sync(c,snapshot)
        self.assertEqual(self.cmd("g","old",ok=False),"COMMAND_REMOVED")
    def test_pipe_independent_metadata(self):
        self.env["CM_TRANSPORT"]="pipe"
        self.assertEqual(self.cmd("help","describe","auth","open")["owner"],"MainCore")

if __name__=="__main__":unittest.main()
