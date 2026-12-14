"""Managed instance integration, isolated signed sessions and real ABC pipeline."""
import base64,hashlib,json,secrets,sqlite3,time,unittest
from contextlib import closing
from unittest.mock import patch
from common import Fault,request
from security_wire import mac,canonical
from maincore.__main__ import dispatch
from linker.abc_apm_fixture import run,fixture_takeover
from linker.apm_owner import apply,apply_gap
from linker.apm_owner_wire import DOMAIN,GAP_DOMAIN
from linker.de_managed_declarations import empty,encode,append_event
from plugins.de_declaration_state import State
import test_de_managed_route as managed

class InstanceSemantics(unittest.TestCase):
    def test_generation_reference_and_tombstone(self):
        for plugin in ("D","E"):
            doc=empty(plugin,"s");st=State(doc)
            st.apply("create",dict(operation_id="decl",id="auth",name="Auth",description="d"))
            a=dict(S="src",F="f",L=1,W=1,V="a"*64)
            e=dict(kind="coordinate_range",start=a,end=dict(a,W=3))
            d=dict(id="d",element=e)
            ref=dict(id="auth",revision=1)
            body=dict(declaration=ref,data=[d]) if plugin=="D" else dict(key=e,data=[d],describe=[dict(target="d",declaration=ref)])
            b=dict(id="i",operation_id="create",instance=body)
            self.assertEqual(st.apply("instance.create",b)[0]["generation"],1)
            self.assertFalse(st.apply("instance.create",b)[1])
            with self.assertRaises(Fault):st.apply("instance.update",dict(b,operation_id="u",expected=2))
            self.assertEqual(st.apply("instance.update",dict(b,operation_id="u",expected=1))[0]["generation"],2)
            st.apply("deactivate",dict(operation_id="revoke",ref=ref,state="REVOKED"))
            with self.assertRaises(Fault):st.apply("instance.get",dict(id="i"))
            st.apply("instance.delete",dict(id="i",operation_id="del",expected=2))
            with self.assertRaises(Fault):st.apply("instance.create",dict(b,operation_id="again"))
            self.assertIn("i",State(doc).tombstones)

class InstanceRoute(unittest.TestCase):
    def prepare(self,plugin):
        self.m=managed.ManagedRoute();self.m.plugin=plugin;self.m.seed_declaration=True
        self.m.setUp();self.addCleanup(self.m.doCleanups)
        self.x=self.m.x;self.g=self.m.g;self.plugin=plugin
        self.x.grant(plugin,"s","1101_auto","1101_auto")
        self.eid=self.m.eid;self.sid=self.m.sess["session_id"]
        self.g.fixture_session("source","data",self.eid,self.sid,"1101",True)
        data=b"ABCDEFGH"
        cmd=dict(contract_version="abc-command/2",operation_id="seed-source",operation="CREATE",
                 target=dict(kind="filename",storage="source",name="data",scope="whole"),
                 location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",
                 data_ref=dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary"))
        self.src=run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),data,
                     self.g.fixture_source(self.eid,self.sid,cmd,data,"generated",100))["manifest"]
        from maincore.de_managed_binding import target_schema
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            p=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
            p["de_instance_enabled"]=True
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
            target_schema(c)
            c.execute("INSERT INTO de_instance_target VALUES(?,?,?,?,?,?,?)",
                      (self.eid,self.m.tecc,plugin,"s",p["policy_version"],"source","data"))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        self.owner=Ed25519PrivateKey.generate()
        with self.g.db(True) as c:
            c.execute("INSERT INTO apm_owner_authority VALUES(1,?,?,?,1)",
                      ("instance-test",1,self.owner.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))
    def call(self,action,body):
        p=dict(plugin=self.plugin,scope="s",action="instance."+action,body=body)
        r=request("MainCore","de.instance",p)
        r["auth"]=dict(session_id=self.sid,tag=mac(self.m.sess["secret"],{"session_id":self.sid,"request":r}))
        return dispatch(r)["result"]
    def body(self):
        a=dict(S="source",F="data",V=self.src["V"],L=1,W=1)
        e=dict(kind="coordinate_range",start=a,end=dict(a,W=4))
        ref=dict(id="auth",revision=1);data=[dict(id="d",element=e)]
        b=dict(declaration=ref,data=data) if self.plugin=="D" else dict(key=e,data=data,describe=[dict(target="d",declaration=ref)])
        return dict(id="i",operation_id="instance-create",instance=b)
    def approve_latest(self,doc,next_action=None,next_body=None):
        m=self.g.inspect("S","F");o=m["next_origin"]-1
        rec=self.g.fixture_record("S","F",o);now=int(time.time())
        b=dict(contract="owner-approval/1",deployment="instance-test",key_epoch=1,S="S",F="F",
               V=m["V"],I=m["I"],P=m["P"],origin=o,start=0,end=rec["length"],permission="1000_auto",
               nonce=secrets.token_hex(16),issued=now,expires=now+30)
        apply(self.g,b,self.owner.sign(DOMAIN+canonical(b)).hex())
        if next_action:
            raw=encode(doc);State(doc).apply("instance."+next_action,next_body)
            pos,_,_=append_event(raw,doc);m=self.g.inspect("S","F");now=int(time.time())
            gap=dict(contract="owner-gap/1",deployment="instance-test",key_epoch=1,S="S",F="F",
                     V=m["V"],I=m["I"],P=m["P"],position=pos,permission="0100_auto",
                     nonce=secrets.token_hex(16),issued=now,expires=now+30)
            apply_gap(self.g,gap,self.owner.sign(GAP_DOMAIN+canonical(gap)).hex())
    def fault(self,code,fn,*args):
        self.x.fault(code,fn,*args)
    def test_tag_create_get_update_delete(self):
        self.prepare("D");b=self.body()
        self.assertEqual(self.call("create",b)["generation"],1)
        self.fault("ACCESS_DENIED",self.call,"get",dict(id="i"))
        doc=empty("D",self.m.scope);st=State(doc)
        st.apply("create",self.x.create_body());st.apply("instance.create",b)
        u=dict(b,operation_id="instance-update",expected=1)
        self.approve_latest(doc,"update",u)
        self.assertEqual(self.call("get",dict(id="i"))["body"],b["instance"])
        self.assertEqual(self.call("update",u)["generation"],2)
        d=dict(id="i",operation_id="instance-delete",expected=2)
        self.approve_latest(doc,"delete",d)
        self.assertTrue(self.call("delete",d)["deleted"])
        self.approve_latest(doc)
        self.fault("INSTANCE_NOT_FOUND",self.call,"get",dict(id="i"))
    def test_grammar_and_source_revocation(self):
        self.prepare("E");b=self.body()
        self.assertEqual(self.call("create",b)["generation"],1)
        self.approve_latest(None)
        self.assertEqual(self.call("get",dict(id="i"))["body"],b["instance"])
        fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
        self.fault("ACCESS_DENIED",self.call,"get",dict(id="i"))
    def test_scope_and_target_fence(self):
        self.prepare("D");b=self.body()
        self.x.grant("D","s","1101_auto","0000_auto")
        self.fault("ACCESS_DENIED",self.call,"create",b)
        self.x.grant("D","s","1101_auto","1101_auto")
        from maincore.abc_beta import execute as actual
        def race(c,r,*args,**kw):
            if r["payload"]["command"]["operation"]=="INSERT":
                fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
            return actual(c,r,*args,**kw)
        with patch("maincore.de_managed.abc_execute",side_effect=race):
            self.fault("VERSION_CONFLICT",self.call,"create",b)
        self.assertEqual(self.g.inspect("S","F"),self.m.m)

    def test_unregistered_stale_and_invalid_sources(self):
        self.prepare("D");b=self.body()
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            c.execute("DELETE FROM de_instance_target")
        self.fault("ACCESS_DENIED",self.call,"create",b)
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            c.execute("INSERT INTO de_instance_target VALUES(?,?,?,?,?,?,?)",
                      (self.eid,self.m.tecc,"D","s",1,"source","data"))
        e=b["instance"]["data"][0]["element"]
        e["start"]["V"]=e["end"]["V"]="a"*64
        self.fault("VERSION_CONFLICT",self.call,"create",b)
        e["start"]["V"]=e["end"]["V"]=self.src["V"];e["end"]["W"]=100
        self.fault("OUT_OF_BOUNDS",self.call,"create",b)
        self.assertEqual(self.g.inspect("S","F"),self.m.m)
