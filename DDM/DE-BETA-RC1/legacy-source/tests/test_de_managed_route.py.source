"""Managed DE declaration lifecycle and signed ABC integration."""
import hashlib,json,sqlite3,secrets,time,unittest
from contextlib import closing
from common import Fault,call
from linker.managed_wire import digest
from linker.de_managed_declarations import empty,encode,load
from plugins.de_declaration_state import State
from linker.abc_managed_resource import command
from linker.abc_apm_fixture import run
from linker.abc_snapshot_pipeline import SnapshotStore
import test_de_metadata_route as metadata
import security_client as auth

class ManagedDocument(unittest.TestCase):
    def test_lifecycle_and_idempotent_replay(self):
        doc=empty("D","scope")
        state=State(doc)
        b=dict(operation_id="op",id="AUTH",name="Auth",description="v1")
        self.assertEqual(state.apply("create",b),(dict(id="AUTH",revision=1),True))
        self.assertEqual(state.apply("create",b),(dict(id="AUTH",revision=1),False))
        with self.assertRaises(Fault):state.apply("create",dict(b,description="changed"))
        state.apply("revise",dict(operation_id="r",id="AUTH",expected=1,description="v2"))
        state.apply("deactivate",dict(operation_id="d",ref=dict(id="AUTH",revision=1),state="REVOKED"))
        rebuilt=State(load(encode(doc),"D","scope"))
        out,_=rebuilt.apply("list",dict(limit=1))
        self.assertEqual(out["items"][0]["state"],"REVOKED")
        out,_=rebuilt.apply("list",dict(after=out["next"],limit=1))
        self.assertEqual(out["items"][0]["state"],"ACTIVE")
    def test_append_splice_exact_and_no_rewrite(self):
        from linker.de_managed_declarations import append_event
        doc=empty("E","scope")
        st=State(doc)
        for i in range(3):
            raw=encode(doc)
            st.apply("create",dict(operation_id="o"+str(i),id="d"+str(i),name="n"+str(i),description="中文 ] , \""))
            pos,payload,total=append_event(raw,doc)
            self.assertEqual(raw[:pos]+payload+raw[pos:],encode(doc))
            self.assertEqual(total,len(raw)+len(payload))
            with self.assertRaises(Fault):append_event(b" "+raw,doc)
        raw=encode(doc)
        st.apply("revise",dict(operation_id="rev",id="d0",expected=1,description="changed"))
        doc["events"][0]["body"]["description"]="tampered"
        with self.assertRaises(Fault):append_event(raw,doc)
    def test_wrong_identity_and_corrupt_history(self):
        doc=empty("E","scope")
        with self.assertRaises(Fault):load(encode(doc),"D","scope")
        with self.assertRaises(Fault):load(encode(doc),"E","other")
        doc["events"].append(dict(action="revise",body=dict(operation_id="r",id="missing",expected=1,description="x")))
        with self.assertRaises(Fault):State(doc)
        doc["events"]=[dict(action="list",body={})]
        with self.assertRaises(Fault):State(doc)

class ManagedRoute(unittest.TestCase):
    def setUp(self):
        self.x=metadata.MetadataRoute()
        self.x.setUp();self.addCleanup(self.x.doCleanups)
        self.root=self.x.root;self.sess=self.x.sess
        self.eid=self.x.enrolled["environment_id"];self.tecc=self.x.enrolled["tecc"]
        self.scope=digest([self.eid,self.tecc,"s"])
        home=self.root/"abc-beta";home.mkdir()
        key=secrets.token_bytes(32);(home/"authority.key").write_bytes(key)
        self.g=SnapshotStore(home,key)
        self.g.fixture_session("S","F",self.eid,self.sess["session_id"],"1101",True)
        plugin=getattr(self,"plugin","D")
        doc=empty(plugin,self.scope)
        if getattr(self,"seed_declaration",False):State(doc).apply("create",self.x.create_body())
        data=encode(doc)
        raw=dict(contract_version="abc-command/2",operation_id="seed-managed-de",operation="CREATE",
                 target=dict(kind="filename",storage="S",name="F",scope="whole"),
                 location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",
                 data_ref=dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary"))
        sid=self.sess["session_id"]
        self.m=run(self.g,self.eid,sid,raw,self.g.fixture_request(self.eid,sid,raw,100),data,
                   self.g.fixture_source(self.eid,sid,raw,data,"generated",100))["manifest"]
        from maincore.de_managed_binding import schema
        with closing(sqlite3.connect(self.root/"maincore.db")) as c,c:
            p=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
            p.update(abc_beta_enabled=True,de_managed_only=True)
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
            schema(c)
            c.execute("INSERT INTO de_managed_binding VALUES(?,?,?,?,?,?,?)",
                      (self.eid,self.tecc,plugin,"s",p["policy_version"],"S","F"))
    def fault(self,code,fn,*a,**kw):self.x.fault(code,fn,*a,**kw)
    def test_signed_bound_resource_and_external_origin(self):
        self.assertEqual(self.x.go()["items"],[])
        self.fault("ACCESS_DENIED",call,"MainCore","abc.execute",{"command":command(self.m,"READ","bypass")},session=self.sess)
        before=self.g.fixture_record("S","F",self.m["next_origin"]-1)
        result=self.x.go("create",self.x.create_body())
        self.assertEqual(result,dict(id="auth",revision=1))
        current=self.g.inspect("S","F")
        self.assertEqual(current["I"],self.m["I"]+1)
        self.assertEqual(self.g.fixture_record("S","F",self.m["next_origin"]-1),before)
        new=self.g.fixture_record("S","F",current["next_origin"]-1)
        self.assertEqual(new["length"],current["size"]-self.m["size"])
        self.assertEqual(new["source"],"external");self.assertIsNone(new["creator"])
        self.fault("ACCESS_DENIED",self.x.go)
        # Explicit isolated administrator approval; no automatic origin grant.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        from linker.apm_owner import apply
        from linker.apm_owner_wire import DOMAIN
        from security_wire import canonical
        owner=Ed25519PrivateKey.generate()
        with self.g.db(True) as db:
            db.execute("INSERT INTO apm_owner_authority VALUES(1,?,?,?,1)",
                       ("managed-de-test",1,owner.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))
        now=int(time.time())
        approval=dict(contract="owner-approval/1",deployment="managed-de-test",key_epoch=1,
                      S="S",F="F",V=current["V"],I=current["I"],P=current["P"],
                      origin=current["next_origin"]-1,start=0,end=new["length"],
                      permission="1000_auto",nonce=secrets.token_hex(16),issued=now,expires=now+30)
        apply(self.g,approval,owner.sign(DOMAIN+canonical(approval)).hex())
        self.assertEqual(self.x.go()["items"][0]["id"],"auth")
        self.assertEqual(self.x.go("create",self.x.create_body()),result)
        self.assertEqual(self.g.inspect("S","F")["I"],current["I"])
        self.fault("ACCESS_DENIED",self.x.go,"revise",dict(operation_id="rev",id="auth",expected=1,description="new"))
        # The prior external event is readable but not agent-owned. Only a
        # separately signed, exact-current-version gap grant permits an append.
        from linker.apm_owner import apply_gap
        from linker.apm_owner_wire import GAP_DOMAIN
        from linker.de_managed_declarations import append_event
        doc=empty("D",self.scope);st=State(doc);st.apply("create",self.x.create_body())
        oldraw=encode(doc)
        st.apply("revise",dict(operation_id="rev",id="auth",expected=1,description="new"))
        pos,payload,total=append_event(oldraw,doc)
        m=self.g.inspect("S","F");now=int(time.time())
        gap=dict(contract="owner-gap/1",deployment="managed-de-test",key_epoch=1,S="S",F="F",
                 V=m["V"],I=m["I"],P=m["P"],position=pos,permission="0100_auto",
                 nonce=secrets.token_hex(16),issued=now,expires=now+30)
        signed=owner.sign(GAP_DOMAIN+canonical(gap)).hex()
        self.fault("INVALID_SIGNATURE",apply_gap,self.g,gap,owner.sign(DOMAIN+canonical(gap)).hex())
        apply_gap(self.g,gap,signed)
        self.fault("REPLAY",apply_gap,self.g,gap,signed)
        # A signed denial is effective immediately, even on the same gap.
        m=self.g.inspect("S","F")
        deny=dict(gap,P=m["P"],permission="0000_auto",nonce=secrets.token_hex(16))
        apply_gap(self.g,deny,owner.sign(GAP_DOMAIN+canonical(deny)).hex())
        self.fault("ACCESS_DENIED",self.x.go,"revise",dict(operation_id="rev",id="auth",expected=1,description="new"))
        m=self.g.inspect("S","F")
        grant=dict(gap,P=m["P"],nonce=secrets.token_hex(16))
        apply_gap(self.g,grant,owner.sign(GAP_DOMAIN+canonical(grant)).hex())
        previous=self.g.fixture_record("S","F",current["next_origin"]-1)
        self.assertEqual(self.x.go("revise",dict(operation_id="rev",id="auth",expected=1,description="new"))["revision"],2)
        final=self.g.inspect("S","F")
        self.assertEqual(final["size"],total)
        self.assertEqual(final["I"],m["I"]+1)
        self.assertEqual(self.g.fixture_record("S","F",current["next_origin"]-1),previous)
        self.assertEqual(self.g.fixture_record("S","F",self.m["next_origin"]-1),before)
        self.fault("ACCESS_DENIED",self.x.go)
        stale=dict(grant,nonce=secrets.token_hex(16))
        self.fault("VERSION_CONFLICT",apply_gap,self.g,stale,owner.sign(GAP_DOMAIN+canonical(stale)).hex())
        self.assertFalse((self.root/"de-metadata"/"D-declarations.sqlite3").exists())
    def test_missing_binding_and_parent_permission_fail_closed(self):
        self.fault("NOT_INITIALIZED",self.x.go,plugin="E")
        self.x.grant("D","s","1000_allow","0000_auto")
        self.fault("APPROVAL_REQUIRED",self.x.go)
        self.x.grant("D","s","1101_auto","0000_auto")
        with closing(sqlite3.connect(self.root/"maincore.db")) as c,c:
            c.execute("DELETE FROM de_managed_binding")
        self.fault("NOT_INITIALIZED",self.x.go)
        self.fault("ACCESS_DENIED",call,"MainCore","abc.execute",{"command":command(self.m,"READ","after-unbind")},session=self.sess)
        self.assertFalse((self.root/"de-metadata"/"D-declarations.sqlite3").exists())

    def test_parent_revocation_before_child_write(self):
        from unittest.mock import patch
        from maincore.abc_beta import execute as actual
        def interleave(conn,req,*args,**kwargs):
            if req["payload"]["command"]["operation"]=="INSERT":
                with closing(sqlite3.connect(self.root/"maincore.db")) as db,db:
                    db.execute("DELETE FROM de_metadata_grant WHERE plugin='D'")
            return actual(conn,req,*args,**kwargs)
        with patch("maincore.de_managed.abc_execute",side_effect=interleave):
            self.fault("ACCESS_DENIED",self.x.go,"create",self.x.create_body())
        self.assertEqual(self.g.inspect("S","F"),self.m)
