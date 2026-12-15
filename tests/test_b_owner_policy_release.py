"""Real owner-signed Linker policy, CAS, route ceiling and English error origins."""
import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from common import call,Fault
from security_wire import canonical
from maincore.b_policy import effective
import security_client as auth
ROOT=Path(__file__).resolve().parents[1]
class Owner(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.env=dict(os.environ,CM_HOME=str(self.root/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        self.key=Ed25519PrivateKey.generate();self.pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        self.cmd("init","--root",str(self.root),"--owner-policy-public-key",self.pub,"--activity-certificates")
        p=patch.dict(os.environ,self.env);p.start();self.addCleanup(p.stop)
    def cmd(self,*args,ok=True):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=self.env,text=True,capture_output=True,timeout=90)
        x=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,x,p.stderr))
        return x["result"] if ok else x
    def fault(self,code,fn,*args,**kw):
        with self.assertRaises(Fault) as e:fn(*args,**kw)
        self.assertEqual(e.exception.code,code);return e.exception
    def sign(self,action,descriptor,rows=None,key=None):
        body=dict(contract="b-owner-policy/1",state_id=descriptor["state_id"],expected_policy_version=descriptor["policy_version"],action=action)
        if action=="replace":body["rules"]=rows
        return dict(body,signature=(key or self.key).sign(canonical(body)).hex())
    def test_owner_signature_cas_revoke_and_rules(self):
        d=call("B","ui.descriptor",{});self.assertTrue(d["enabled"])
        rule=[dict(target="G",operation="space.list",permission="0000_auto")]
        wrong=self.sign("replace",d,rule,Ed25519PrivateKey.generate())
        self.fault("INVALID_SIGNATURE",call,"B","ui.replace",wrong)
        good=self.sign("replace",d,rule)
        self.fault("ACCESS_DENIED",call,"B","ui.replace",good,session=auth.session())
        a=call("B","ui.replace",good);self.assertEqual(a["policy_version"],d["policy_version"]+1)
        self.assertTrue(a["sessions_invalidated"])
        self.fault("POLICY_CHANGED",call,"B","ui.replace",good)
        self.assertEqual(self.cmd("g","space","list",ok=False)["code"],"POLICY_CHANGED")
        self.cmd("auth","open","--rwxd","1000")
        e=self.cmd("g","space","list",ok=False);self.assertEqual(e["code"],"ACCESS_DENIED")
        self.assertEqual(e["error"]["location"]["component"],"B")
        self.assertIn("formats",self.cmd("g","format","list"))
        q=call("B","ui.inspect",self.sign("inspect",a));self.assertEqual(q["rules"],rule)
        self.assertNotIn("b_route_rules",call("MainCore","policy.get",{}))
        self.assertNotIn("b_owner_public_key",call("MainCore","policy.get",{}))
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.root/"state"/"maincore.db")) as db:
            h=db.execute("SELECT version,kind FROM b_policy_history ORDER BY version").fetchall()
        self.assertEqual(h,[(d["policy_version"],"OBSERVED_BASELINE"),(a["policy_version"],"OWNER_REPLACE")])
        b=call("B","ui.replace",self.sign("replace",a,[dict(target="G",operation="space.list",permission="1000_allow")]))
        self.cmd("auth","open","--rwxd","1000")
        self.assertEqual(self.cmd("g","space","list",ok=False)["code"],"APPROVAL_REQUIRED")
        c=call("B","ui.replace",self.sign("replace",b,[]))
        self.cmd("auth","open","--rwxd","1000")
        self.assertIn("spaces",self.cmd("g","space","list"))
    def test_global_and_configuration(self):
        d=call("B","ui.descriptor",{})
        call("B","ui.replace",self.sign("replace",d,[dict(target="*",operation="*",permission="1000_auto")]))
        self.cmd("auth","open","--rwxd","1110")
        self.assertEqual(self.cmd("config","set","page_size","30",ok=False)["code"],"ACCESS_DENIED")
        self.assertIn("formats",self.cmd("g","format","list"))
    def test_no_expansion_and_overlap(self):
        pol=dict(b_owner_public_key=self.pub,b_route_rules=[dict(target="*",operation="*",permission="1111_auto"),dict(target="G",operation="space.list",permission="1000_auto")])
        self.assertEqual(effective(pol,"G","space.list",8,8,{}),8)
        self.fault("ACCESS_DENIED",effective,pol,"G","space.list",4,4,{})
    def test_broker_confirmation_cas_and_no_replay(self):
        from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask
        seen=[]
        def confirm(preview):
            seen.append(preview)
            # A mutated display object cannot modify the canonical approved body.
            preview["replacement"]["rules"].clear()
            return True
        broker=ApprovalTask(call,self.key,confirm)
        d=call("B","ui.descriptor",{})
        draft=dict(expected_policy_version=d["policy_version"],rules=[
            dict(target="G",operation="space.list",permission="1000_auto")])
        p=broker.prepare(draft)
        draft["rules"].clear()
        a=broker.AE(p["request_id"],p["digest"])
        self.assertEqual(a["policy_version"],d["policy_version"]+1)
        self.assertTrue(a["sessions_invalidated"])
        self.assertEqual(a["rules"],[dict(target="G",operation="space.list",permission="1000_auto")])
        self.assertEqual(len(seen),1)
        self.fault("REPLAY_DENIED",broker.AE,p["request_id"],p["digest"])
        self.fault("POLICY_CHANGED",broker.prepare,draft)
        self.fault("ACCESS_DENIED",ApprovalTask(call,Ed25519PrivateKey.generate(),confirm).prepare,
                   dict(expected_policy_version=a["policy_version"],rules=[]))

    def test_broker_deny_expiry_conflict_revoke(self):
        from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask
        from unittest.mock import patch
        d=call("B","ui.descriptor",{})
        draft=dict(expected_policy_version=d["policy_version"],rules=[])
        def run(broker,p,code):
            self.fault(code,broker.AE,p["request_id"],p["digest"])
            self.fault("REPLAY_DENIED",broker.AE,p["request_id"],p["digest"])
        b=ApprovalTask(call,self.key,lambda _:False)
        run(b,b.prepare(draft),"ACCESS_DENIED")
        b=ApprovalTask(call,self.key,lambda _:True)
        p=b.prepare(draft)
        self.fault("ACCESS_DENIED",b.AE,p["request_id"],"0"*64)
        self.fault("REPLAY_DENIED",b.AE,p["request_id"],p["digest"])
        with patch("plugins.OwnerBroker.tasks.OB_T001.time.monotonic",return_value=1):
            p=b.prepare(draft)
        with patch("plugins.OwnerBroker.tasks.OB_T001.time.monotonic",return_value=1000):
            run(b,p,"PERMIT_EXPIRED")
        p=b.prepare(draft)
        self.assertTrue(b.cancel(p["request_id"]))
        self.fault("REPLAY_DENIED",b.AE,p["request_id"],p["digest"])
        def revoke(_):
            b.revoke_pending()
            return True
        b=ApprovalTask(call,self.key,revoke)
        run(b,b.prepare(draft),"ACCESS_DENIED")
        def concurrent_update(_):
            call("B","ui.replace",self.sign("replace",d,[]))
            return True
        b=ApprovalTask(call,self.key,concurrent_update)
        run(b,b.prepare(draft),"POLICY_CHANGED")
        self.assertEqual(call("B","ui.descriptor",{})["policy_version"],d["policy_version"]+1)

    def test_broker_rejects_unsupported_permission_and_route_passthrough(self):
        from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask
        b=ApprovalTask(call,self.key,lambda _:True)
        d=call("B","ui.descriptor",{})
        draft=dict(expected_policy_version=d["policy_version"],rules=[])
        self.fault("INVALID_REQUEST",b.prepare,dict(draft,target="MainCore",operation="init"))
        self.fault("INVALID_PERMISSION",b.prepare,dict(draft,rules=[
            dict(target="G",operation="space.list",permission="1000_agent")]))
        self.assertEqual(call("B","ui.descriptor",{})["policy_version"],d["policy_version"])

if __name__=="__main__":unittest.main()
