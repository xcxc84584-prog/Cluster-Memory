"""Real owner setup and signed ABC CRUD without test-only database provisioning."""
import base64,hashlib,os,tempfile,unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from common import call,Fault
from security_wire import canonical
import security_client as auth
class ManagedOwner(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        p=patch.dict(os.environ,{"CM_HOME":t.name,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot"});p.start();self.addCleanup(p.stop)
        self.key=Ed25519PrivateKey.generate();pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        call("MainCore","init",dict(roots=[],hosts=[],owner_policy_public_key=pub))
        auth.enroll();self.eid=auth.identity(auth.key())[0]
        auth.open_session("1110")
    def fault(self,code,fn,*args,**kw):
        with self.assertRaises(Fault) as e:fn(*args,**kw)
        self.assertEqual(e.exception.code,code)
    def owner_body(self,action,**extra):
        d=call("B","ui.descriptor",{})
        p=dict(contract="managed-owner/1",state_id=d["state_id"],expected_policy_version=d["policy_version"],action=action,**extra)
        p["signature"]=self.key.sign(canonical(p)).hex();return p
    def owner(self,action,**extra):return call("B","managed."+action,self.owner_body(action,**extra))
    def grant(self):
        return dict(S="S",F="F",environment_id=self.eid,rwxd="1101",can_create=True)
    def create(self,oid="create"):
        raw=dict(contract_version="abc-command/2",operation_id=oid,operation="CREATE",target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
        return self.payload(raw,b"ABCD")
    def payload(self,raw,data=None):
        out=dict(command=raw)
        if data is not None:
            raw["data_ref"]=dict(id="payload",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary")
            out["data"]=base64.b64encode(data).decode("ascii")
        return out
    def command(self,m,op,oid,a,b,data=None):
        def point(n):return dict(S="S",F="F",L=1,W=n+1,V=m["V"])
        raw=dict(contract_version="abc-command/2",operation_id=oid,operation=op,target=dict(kind="coordinate_range",start=point(a),end=point(b)),location_code="00",coordinate_version="byte-gap/1",binding_token="managed-byte@1.0.0",expected_current_revision=m["V"],expected_iteration=m["I"])
        return self.payload(raw,data)
    def execute(self,req):return call("MainCore","abc.execute",req,session=auth.session())
    def inv(self):return self.owner("inventory",S="S",F="F",after=0,limit=10)
    def test_actual_owner_crud(self):
        p=self.owner_body("bootstrap",max_rwxd="1111")
        self.fault("ACCESS_DENIED",call,"B","managed.bootstrap",p,session=auth.session())
        bad=dict(p,signature="0"*128);self.fault("INVALID_SIGNATURE",call,"B","managed.bootstrap",bad)
        self.assertTrue(call("B","managed.bootstrap",p)["enabled"])
        self.fault("POLICY_CHANGED",call,"B","managed.bootstrap",p)
        auth.open_session("1101")
        self.fault("ACCESS_DENIED",self.execute,self.create())
        self.owner("replace",grants=[self.grant()])
        self.fault("POLICY_CHANGED",self.execute,self.create())
        auth.open_session("1101")
        m=self.execute(self.create())["manifest"]
        self.fault("ACCESS_DENIED",self.execute,self.command(m,"READ","unapproved",0,4))
        meta=call("C","managed.calibrate",dict(S="S",F="F"),session=auth.session())
        self.assertEqual(meta["V"],m["V"]);self.assertFalse(meta["range_verified"])
        self.fault("ACCESS_DENIED",call,"C","managed.calibrate",dict(S="S",F="F",expected_revision=m["V"],start=0,end=4),session=auth.session())
        q=self.inv();self.assertEqual(q["origins"][0]["source"],"external")
        args=dict(S="S",F="F",V=m["V"],P=m["P"],origin=1,start=0,end=4,permission="1101_auto")
        self.owner("adopt",**args)
        self.fault("VERSION_CONFLICT",self.owner,"adopt",**args)
        m=self.inv()["manifest"]
        cal=call("C","managed.calibrate",dict(S="S",F="F",expected_revision=m["V"],start=0,end=4),session=auth.session())
        self.assertTrue(cal["range_verified"]);self.assertEqual(cal["range"]["end"]["W"],5)
        self.assertFalse(cal["mutation_authorized"])
        self.fault("VERSION_CONFLICT",call,"C","managed.calibrate",dict(S="S",F="F",expected_revision="0"*64,start=0,end=4),session=auth.session())
        self.assertEqual(base64.b64decode(self.execute(self.command(m,"READ","read",0,4))["data"]),b"ABCD")
        self.owner("gap",S="S",F="F",V=m["V"],P=m["P"],position=1,permission="0100_auto")
        m=self.inv()["manifest"]
        m=self.execute(self.command(m,"UPDATE","update",1,2,b"X"))["manifest"]
        self.fault("ACCESS_DENIED",self.execute,self.command(m,"READ","new-unapproved",1,2))
        self.owner("adopt",S="S",F="F",V=m["V"],P=m["P"],origin=2,start=0,end=1,permission="1101_auto")
        m=self.inv()["manifest"]
        self.assertEqual(base64.b64decode(self.execute(self.command(m,"READ","updated",0,4))["data"]),b"AXCD")
        self.owner("gap",S="S",F="F",V=m["V"],P=m["P"],position=4,permission="0100_auto")
        m=self.inv()["manifest"]
        m=self.execute(self.command(m,"INSERT","append",4,4,b"Z"))["manifest"]
        self.owner("adopt",S="S",F="F",V=m["V"],P=m["P"],origin=3,start=0,end=1,permission="1101_auto")
        m=self.inv()["manifest"]
        m=self.execute(self.command(m,"DELETE","delete",4,5))["manifest"]
        self.assertEqual(base64.b64decode(self.execute(self.command(m,"READ","final",0,4))["data"]),b"AXCD")
        auth.open_session("1000")
        self.assertEqual(base64.b64decode(self.execute(self.command(m,"READ","new-session",0,4))["data"]),b"AXCD")
        self.fault("ACCESS_DENIED",self.execute,self.command(m,"DELETE","readonly",0,1))
        self.assertNotIn("managed_grants",call("MainCore","policy.get",{}))
        self.owner("replace",grants=[])
        auth.open_session("1000")
        self.fault("ACCESS_DENIED",self.execute,self.command(m,"READ","revoked-grant",0,4))
if __name__=="__main__":unittest.main()
