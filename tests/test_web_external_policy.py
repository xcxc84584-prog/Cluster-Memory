"""Real signed Owner -> MainCore -> G read regression, no mock policy."""
import hashlib,json,os,tempfile,unittest,base64
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from common import call,Fault
import security_client as auth
from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask
from plugins.OwnerBroker.external_review import prepare_patch,inspect

class ExternalPolicy(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.folder=self.root/"docs";self.folder.mkdir()
        self.public=self.folder/"public.txt";self.public.write_bytes(b"public")
        self.private=self.folder/"private.txt";self.private.write_bytes(b"private")
        env=patch.dict(os.environ,CM_HOME=str(self.root/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        env.start();self.addCleanup(env.stop)
        self.key=Ed25519PrivateKey.generate()
        call("MainCore","init",dict(roots=[str(self.folder)],hosts=[],diagnostic=True,
             owner_policy_public_key=self.key.public_key().public_bytes_raw().hex()))
        auth.enroll();auth.open_session("1110")
        self.signed("space.mount",dict(storage_id="folder",source=str(self.folder)))
        self.signed("space.mount",dict(storage_id="alias",source=str(self.private)))

    def signed(self,op,p,session=None):
        return call("G",op,p,session=session or auth.session())
    def denied(self,code,op,p,session=None):
        with self.assertRaises(Fault) as err:self.signed(op,p,session)
        self.assertEqual(err.exception.code,code)
    def row(self,path,kind,permission):
        return dict(path=str(path),kind=kind,permission=permission)
    def replace(self,patches,expected=None):
        b=ApprovalTask(call,self.key,lambda _:True)
        d=b.VU()
        q=dict(schema="cm-external-policy-proposal/1",owner_review_state=hashlib.sha256(d["state_id"].encode("ascii")).hexdigest(),
               expected_policy_version=d["policy_version"] if expected is None else expected,patches=patches)
        draft=prepare_patch(q,d,inspect(call,self.key,d))
        ticket=b.prepare(draft)
        out=b.AE(ticket["request_id"],ticket["digest"])
        auth.open_session("1110")
        return out
    def read(self,storage,resource):
        return base64.b64decode(self.signed("native.read",dict(storage_id=storage,resource=resource,length=64))["data"])
    def test_nearest_folder_deny_alias_restore_and_revoke(self):
        self.assertEqual(self.read("folder","private.txt"),b"private")
        old=auth.session()
        result=self.replace([self.row(self.folder,"folder","1000_auto"),self.row(self.private,"file","0000_auto")])
        self.assertEqual(len(result["external_rules"]),2)
        self.denied("POLICY_CHANGED","native.read",dict(storage_id="alias",length=64),old)
        self.assertEqual(self.read("folder","public.txt"),b"public")
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="folder",resource="private.txt",length=64))
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="alias",length=64))
        self.assertEqual(self.signed("native.list",dict(storage_id="folder"))["resources"],["public.txt"])
        tree=self.signed("space.list",{"view":"permission-tree"})
        self.assertEqual(tree["permissions"]["alias"]["permission"],"0000_auto")
        self.assertEqual(tree["permissions"]["folder"]["permission"],"1000_auto")
        self.replace([self.row(self.private,"file",None)])
        self.assertEqual(self.read("alias",""),b"private")
        self.replace([self.row(self.private,"file","1000_allow")])
        self.denied("APPROVAL_REQUIRED","native.read",dict(storage_id="alias",length=64))
        self.assertNotIn("b_external_rules",call("MainCore","policy.get",{}))
        self.assertEqual(self.private.read_bytes(),b"private")
    def test_unsupported_modes_wrong_state_and_empty_overlay(self):
        for permission in ("1100_auto","1000_agent"):
            with self.assertRaises(Fault):self.replace([self.row(self.private,"file",permission)])
        d=call("B","ui.descriptor",{})
        with self.assertRaises(Fault):self.replace([self.row(self.private,"file","1000_auto")],expected=d["policy_version"]+1)
        b=ApprovalTask(call,self.key,lambda _:True)
        ticket=b.prepare(dict(expected_policy_version=d["policy_version"],rules=[],external_rules=[]))
        b.AE(ticket["request_id"],ticket["digest"])
        auth.open_session("1110")
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="alias",length=64))
        self.denied("ACCESS_DENIED","native.list",dict(storage_id="folder"))

if __name__=="__main__":unittest.main()
