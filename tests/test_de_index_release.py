"""Real signed private D/E index management, CLI and authority regression."""
import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from common import call,Fault
from security_wire import canonical
import security_client as auth
ROOT=Path(__file__).resolve().parents[1]
class LiveIndex(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.env=dict(CM_HOME=t.name,CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        p=patch.dict(os.environ,self.env);p.start();self.addCleanup(p.stop)
        self.key=Ed25519PrivateKey.generate();pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        call("MainCore","init",dict(roots=[],hosts=[],owner_policy_public_key=pub,index_management_enabled=True))
        auth.enroll()
        d=call("B","ui.descriptor",{})
        p=dict(contract="managed-owner/1",state_id=d["state_id"],expected_policy_version=d["policy_version"],action="bootstrap",max_rwxd="1111")
        p["signature"]=self.key.sign(canonical(p)).hex();call("B","managed.bootstrap",p)
        auth.open_session("1101")
    def index(self,t,op,p):return call(t,"index."+op,p,session=auth.session())
    def fault(self,code,fn,*args):
        with self.assertRaises(Fault) as e:fn(*args)
        self.assertEqual(e.exception.code,code)
    def point(self,w,v="a"*64):return dict(S="S",F="F",L=1,W=w,V=v)
    def payload(self,t,rev=1):
        d=dict(id="tag",revision=rev)
        data=[dict(id="data",element=dict(kind="coordinate_range",start=self.point(1),end=self.point(4)))]
        return dict(declaration=d,data=data) if t=="D" else dict(key=dict(kind="coordinate",point=self.point(1)),data=data,describe=[dict(target="data",declaration=d)])
    def query(self,t,v=1,version="a"*64):
        return dict(declaration=dict(id="tag",revision=v),after="",limit=10) if t=="D" else dict(key=dict(kind="coordinate",point=self.point(1,version)),mode="EXACT",after="",limit=10)
    def test_both_lifecycles_and_read_only(self):
        for t in ("D","E"):
            self.index(t,"declare",dict(operation_id="declare",id="tag",name="Topic",description="Initial"))
            self.index(t,"put",dict(operation_id="put",id="entry",body=self.payload(t)))
            q=self.index(t,"query",self.query(t));self.assertEqual(len(q["items"]),1);self.assertFalse(q["items"][0]["actionable"])
            self.assertEqual(self.index(t,"get",dict(id="entry"))["generation"],1)
            self.fault("GENERATION_CONFLICT",self.index,t,"update",dict(operation_id="bad",id="entry",expected_generation=2,body=self.payload(t)))
            self.index(t,"revise",dict(operation_id="revise",id="tag",expected_revision=1,description="Revised"))
            self.assertFalse(self.index(t,"get",dict(id="entry"))["declarations_active"])
            if t=="D":self.fault("DECLARATION_INACTIVE",self.index,t,"query",self.query(t))
            else:self.assertEqual(self.index(t,"query",self.query(t))["items"],[])
            self.index(t,"update",dict(operation_id="update",id="entry",expected_generation=1,body=self.payload(t,2)))
            self.assertEqual(len(self.index(t,"query",self.query(t,2))["items"]),1)
            if t=="E":self.assertEqual(self.index(t,"query",self.query(t,2,"b"*64))["items"],[])
            self.index(t,"delete",dict(operation_id="delete",id="entry",expected_generation=2))
            self.fault("INSTANCE_NOT_FOUND",self.index,t,"get",dict(id="entry"))
            self.fault("INSTANCE_CONFLICT",self.index,t,"put",dict(operation_id="reuse",id="entry",body=self.payload(t,2)))
            self.index(t,"retire",dict(operation_id="retire",id="tag",expected_revision=2))
        auth.open_session("1000")
        for t in ("D","E"):
            self.assertEqual(self.index(t,"declarations",dict(after="",limit=10))["items"][0]["state"],"REVOKED")
            self.fault("ACCESS_DENIED",self.index,t,"declare",dict(operation_id="no",id="no",name="No",description="Denied"))
        self.fault("AUTH_REQUIRED",call,"D","index.get",dict(id="entry"))
    def test_cli_and_owner_route_denial(self):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),"d","index","declare","--stdin"],cwd=ROOT,input=json.dumps(dict(operation_id="cli",id="x",name="X",description="CLI")),text=True,capture_output=True,timeout=90)
        self.assertEqual(p.returncode,0,p.stdout+p.stderr)
        self.assertEqual(self.index("D","declarations",dict(after="",limit=10))["items"][0]["id"],"x")
        d=call("B","ui.descriptor",{})
        p=dict(contract="b-owner-policy/1",state_id=d["state_id"],expected_policy_version=d["policy_version"],action="replace",rules=[dict(target="D",operation="index.declarations",permission="0000_auto")])
        p["signature"]=self.key.sign(canonical(p)).hex();call("B","ui.replace",p)
        auth.open_session("1000")
        self.fault("ACCESS_DENIED",self.index,"D","declarations",dict(after="",limit=10))
        self.assertEqual(self.index("E","declarations",dict(after="",limit=10))["items"],[])
if __name__=="__main__":unittest.main()
