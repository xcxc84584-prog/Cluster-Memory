"""Signed maintenance removes only obsolete acceleration references."""
import os,tempfile,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from security_wire import canonical
from unittest.mock import patch
from common import call,Fault
import security_client as auth
class Maintenance(unittest.TestCase):
    def test_live(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot"}):
            key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
            call("MainCore","init",dict(roots=[],hosts=[],maintenance_enabled=True,index_management_enabled=True,owner_policy_public_key=pub))
            auth.enroll()
            desc=call("B","ui.descriptor",{})
            body=dict(contract="managed-owner/1",state_id=desc["state_id"],expected_policy_version=desc["policy_version"],action="bootstrap",max_rwxd="1111")
            body["signature"]=key.sign(canonical(body)).hex();call("B","managed.bootstrap",body)
            auth.open_session("1111")
            def d(op,p):return call("D","index."+op,p,session=auth.session())
            def tick():return call("MainCore","maintenance.index.tick",{},session=auth.session())
            d("declare",dict(operation_id="decl",id="tag",name="Topic",description="Test"))
            # Real signed owner bootstrap allows D without a fixture grant.
            point=dict(S="S",F="F",L=1,W=1,V="a"*64)
            d("put",dict(operation_id="put",id="entry",body=dict(declaration=dict(id="tag",revision=1),data=[dict(id="x",element=dict(kind="coordinate",point=point))])))
            d("declare",dict(operation_id="decl2",id="retired",name="Retired",description="Test"))
            d("put",dict(operation_id="put2",id="old",body=dict(declaration=dict(id="retired",revision=1),data=[dict(id="x",element=dict(kind="coordinate",point=point))])))
            d("retire",dict(operation_id="retire",id="retired",expected_revision=1))
            a=tick();self.assertEqual(a["state"],"COMPLETED");self.assertEqual(a["scanned"],2);self.assertEqual(a["removed"],1)
            self.assertFalse(d("get",dict(id="old"))["declarations_active"])
            self.assertEqual(tick()["state"],"NOT_DUE")
            self.assertEqual(len(d("query",dict(declaration=dict(id="tag",revision=1),after="",limit=1))["items"]),1)
            auth.open_session("1000")
            with self.assertRaises(Fault) as e:tick()
            self.assertEqual(e.exception.code,"ACCESS_DENIED")
if __name__=="__main__":unittest.main()
