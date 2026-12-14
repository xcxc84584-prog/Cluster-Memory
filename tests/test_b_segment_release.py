"""Owner-signed managed segment restrictions; real signed ABC beta bridge.
Storage provisioning remains trusted test setup, never an Agent grant API.
"""
import base64,hashlib,json,os,secrets,sqlite3,tempfile,unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from common import call,Fault
from security_wire import canonical
from linker.abc_apm_fixture import run
from linker.abc_snapshot_pipeline import SnapshotStore
from linker.b_policy_wire import segments
from maincore.b_segment_policy import Guard
import security_client as auth
def rule(a=0,b=4,permission="1101_auto",origin=1):
    return dict(kind="origin",S="S",F="F",origin=origin,start=a,end=b,permission=permission)
def gap(v,pos):
    return dict(kind="gap",S="S",F="F",V=v,position=pos,permission="0100_auto")
def extent(a,n,origin=1):return dict(origin=origin,origin_offset=a,length=n)
def ref(data):return dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary")
class PolicyTests(unittest.TestCase):
    def fault(self,code,fn,*args,**kwargs):
        with self.assertRaises(Fault) as e:fn(*args,**kwargs)
        self.assertEqual(e.exception.code,code);return e.exception
    def test_coverage_intersection_and_gap(self):
        v="a"*64;g=Guard(dict(b_segment_rules=segments([rule(0,2),rule(2,4),gap(v,1)])),{},"S","F")
        g.check([extent(0,4)],"1000","1101");g.gap({"V":v},1,"1101")
        self.fault("SEGMENT_NOT_AUTHORIZED",g.check,[extent(1,4)],"1000","1101")
        self.fault("SEGMENT_NOT_AUTHORIZED",g.check,[extent(0,1,2)],"1000","1101")
        self.fault("SEGMENT_NOT_AUTHORIZED",g.gap,{"V":"b"*64},1,"1101")
        self.fault("SEGMENT_NOT_AUTHORIZED",g.create)
        h=Guard(dict(b_segment_rules=segments([rule(0,4),rule(1,3,"1000_allow")])),{},"S","F")
        self.fault("APPROVAL_REQUIRED",h.check,[extent(1,1)],"1000","1101")
        self.fault("SEGMENT_NOT_AUTHORIZED",h.check,[extent(1,1)],"0001","1101")
        self.fault("POLICY_CONFLICT",segments,[rule(),rule()])
    def test_signed_owner_and_actual_crud_scope(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot"}):
            key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
            call("MainCore","init",dict(roots=[],hosts=[],owner_policy_public_key=pub))
            # Only the existing owner-provisioned beta store is in scope.
            with closing(sqlite3.connect(Path(t)/"maincore.db")) as db,db:
                p=json.loads(db.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
                p.update(abc_beta_enabled=True,max_rwxd="1101")
                db.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
            auth.enroll();auth.open_session("1101");actor=auth.identity(auth.key())[0];sid=auth.session()["session_id"]
            root=Path(t)/"abc-beta";root.mkdir();secret=secrets.token_bytes(32);(root/"authority.key").write_bytes(secret)
            store=SnapshotStore(root,secret);store.fixture_session("S","F",actor,sid,"1101",True)
            data=b"ABCDEFGH"
            seed=dict(contract_version="abc-command/2",operation_id="seed",operation="CREATE",target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",data_ref=ref(data))
            m=run(store,actor,sid,seed,store.fixture_request(actor,sid,seed,100),data,store.fixture_source(actor,sid,seed,data,"generated",100))["manifest"]
            d=call("B","ui.descriptor",{})
            def replace(d,segments_arg=None):
                p=dict(contract="b-owner-policy/1",state_id=d["state_id"],expected_policy_version=d["policy_version"],action="replace",rules=[])
                if segments_arg is not None:p["segments"]=segments_arg
                p["signature"]=key.sign(canonical(p)).hex()
                return call("B","ui.replace",p)
            a=replace(d,[rule(),gap(m["V"],1)])
            b=replace(a)
            self.assertEqual(a["segments"],b["segments"])
            self.assertNotIn("b_segment_rules",call("MainCore","policy.get",{}))
            auth.open_session("1101");sess=auth.session()
            store.fixture_session("S","F",actor,sess["session_id"],"1101",True)
            m=store.inspect("S","F")
            def command(op,oid,x,y,manifest,payload=None):
                def point(n):return dict(S="S",F="F",L=1,W=n+1,V=manifest["V"])
                raw=dict(seed,operation=op,operation_id=oid,target=dict(kind="coordinate_range",start=point(x),end=point(y)),expected_current_revision=manifest["V"],expected_iteration=manifest["I"])
                raw.pop("data_ref")
                req=dict(command=raw)
                if payload is not None:
                    raw["data_ref"]=ref(payload);req["data"]=base64.b64encode(payload).decode("ascii")
                return req
            def execute(req):return call("MainCore","abc.execute",req,session=sess)
            self.assertEqual(base64.b64decode(execute(command("READ","allowed",0,4,m))["data"]),b"ABCD")
            e=self.fault("SEGMENT_NOT_AUTHORIZED",execute,command("READ","cross",3,5,m))
            self.assertEqual(e.detail["location"]["component"],"B")
            self.fault("SEGMENT_NOT_AUTHORIZED",execute,command("DELETE","deny-delete",4,5,m))
            self.fault("SEGMENT_NOT_AUTHORIZED",execute,command("INSERT","deny-gap",2,2,m,b"Z"))
            self.assertEqual(store.inspect("S","F"),m)
            result=execute(command("UPDATE","allowed-update",1,2,m,b"X"))
            self.assertEqual(result["status"],"COMMITTED")
            after=store.inspect("S","F")
            self.fault("SEGMENT_NOT_AUTHORIZED",execute,command("READ","new-origin",1,2,after))
            self.fault("SEGMENT_NOT_AUTHORIZED",execute,command("INSERT","stale-gap",1,1,after,b"Z"))
            self.assertEqual(store.inspect("S","F"),after)
            # Stable origin coordinates survive displacement: original A still readable.
            self.assertEqual(base64.b64decode(execute(command("READ","surviving-origin",0,1,after))["data"]),b"A")
if __name__=="__main__":unittest.main()
