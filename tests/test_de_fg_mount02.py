"""Isolated DE-FG integration tests; no live state."""
import base64,json,tempfile,unittest,os,sys,hashlib,importlib.util
from pathlib import Path
from common import Fault
from linker.de_fg_mount_fixture import MountPort,cli_runner
from linker.de_managed_list_fixture import ManagedListPort
from test_de_fg_mount import Runner,D,doc,ref,lookup,FMT
from linker.abc_apm_fixture import run
import test_abc_stage_snapshot as snapshots

class MountCache(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.runner=Runner();self.d=D(Path(t.name)/"tag-mount-fixture.sqlite3",MountPort(self.runner,fixture=True),fixture=True)
        self.d.mount("s","L","source","",FMT,lookup)
    def streams(self):return self.runner.calls.count(("g","native","stream"))
    def test_verified_hit(self):
        n=self.streams();self.assertEqual(self.d.read("s","L",lookup),doc());self.assertEqual(self.streams(),n)
    def test_tampered_cache_refetched(self):
        with self.d.db() as db:db.execute("UPDATE cache SET body=?",(b"bad",))
        n=self.streams();self.assertEqual(self.d.read("s","L",lookup),doc());self.assertEqual(self.streams(),n+1)
    def test_hash_change_same_metadata(self):
        self.runner.raw=json.dumps(doc(w=7)).encode()
        n=self.streams();self.assertEqual(self.d.read("s","L",lookup),doc(w=7));self.assertEqual(self.streams(),n+1)
    def test_binding_change_refetch(self):
        self.runner.token="other";n=self.streams()
        self.d.read("s","L",lookup);self.assertEqual(self.streams(),n+1)

class Managed(unittest.TestCase):
    def setUp(self):
        self.x=snapshots.SnapshotTests();self.x.setUp();self.addCleanup(self.x.doCleanups);self.g=self.x.g
        self.m=self.x.seed(b=json.dumps(doc()).encode())
        def call(req):
            raw=req["command"];data=base64.b64decode(req.get("data",""),validate=True)
            t=self.g.fixture_request("a","s",raw,100)
            source=self.g.fixture_source("a","s",raw,data,"generated",100) if data else None
            result=run(self.g,"a","s",raw,t,data,source,100,clock=lambda:100)
            if result.get("status")=="READ":result=dict(result,data=base64.b64encode(result["data"]).decode(),encoding="base64")
            return result
        self.port=ManagedListPort(call,fixture=True)
    def test_replace(self):
        self.assertEqual(self.port.read(self.m,"tag","r0"),doc())
        out=self.port.replace(self.m,"tag",doc(w=9),lookup,read_id="r1",write_id="w1")
        self.assertEqual(self.port.read(out["manifest"],"tag","r2"),doc(w=9))
        with self.assertRaises(Fault):self.port.replace(self.m,"tag",doc(w=3),lookup,read_id="r3",write_id="w3")
    def test_invalid_declaration(self):
        with self.assertRaises(Fault):self.port.replace(self.m,"tag",doc(w=9),lambda _:None,read_id="r1",write_id="w1")
        self.assertEqual(self.g.inspect("S","F"),self.m)
    def test_wrong_kind(self):
        with self.assertRaises(Fault):self.port.read(self.m,"grammar","r0")

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"cryptography dependency missing")
class RealGF(unittest.TestCase):
    def test_real_mount(self):
        with tempfile.TemporaryDirectory() as t:
            b=Path(t);root=b/"allowed";root.mkdir()
            f=root/"list.tag.json";f.write_bytes(json.dumps(doc()).encode())
            env=dict(os.environ,CM_HOME=str(b/"state"),CM_TRANSPORT="oneshot",PYTHONUTF8="1")
            call=cli_runner(Path(__file__).resolve().parents[1],env)
            call("init","--root",str(root),"--diagnostic-read")
            call("g","space","mount","--id","tags","--source",str(f))
            call("f","function","bind","--format",FMT,"--function","utf8@1.0.0","--coordinate-version","unicode-codepoint/1")
            port=MountPort(call,fixture=True)
            first=port.read("tags","",FMT,"tag")
            self.assertEqual(first["document"],doc())
            identity={k:first[k] for k in ("storage","resource","format","binding","version","sha256")}
            self.assertTrue(port.read("tags","",FMT,"tag",cached=(identity,first["raw"]))["cache_hit"])

    def test_signed_managed_replace(self):
        self._signed_managed_replace(False)

    def test_signed_managed_replace_owner_ec(self):
        self._signed_managed_replace(True)

    def test_signed_de_abc_source_read(self):
        self._signed_managed_replace(True,source_adapter=True)

    def _signed_managed_replace(self,use_owner_ec,source_adapter=False):
        import secrets,sqlite3
        from contextlib import closing
        from unittest.mock import patch
        from common import call
        import security_client as auth
        from linker.abc_snapshot_pipeline import SnapshotStore
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot"}):
            call("MainCore","init",{"roots":[],"hosts":[]})
            auth.enroll()
            # Explicit isolated owner provisioning, identical to ABC Beta regression.
            with closing(sqlite3.connect(Path(t)/"maincore.db")) as c,c:
                pol=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
                pol.update(abc_beta_enabled=True,max_rwxd="1101")
                c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(pol),))
            auth.open_session("1101");sess=auth.session();sid=sess["session_id"];actor=auth.identity(auth.key())[0]
            root=Path(t)/"abc-beta";root.mkdir();key=secrets.token_bytes(32);(root/"authority.key").write_bytes(key)
            g=SnapshotStore(root,key);g.fixture_session("S","F",actor,sid,"1101",True)
            data=json.dumps(doc()).encode()
            raw=dict(contract_version="abc-command/2",operation_id="seed",operation="CREATE",target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",data_ref=dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary"))
            m=run(g,actor,sid,raw,g.fixture_request(actor,sid,raw,100),data,g.fixture_source(actor,sid,raw,data,"generated",100))["manifest"]
            port=ManagedListPort(lambda req:call("MainCore","abc.execute",req,session=sess),fixture=True)
            self.assertEqual(port.read(m,"tag","r0"),doc())
            if source_adapter:
                from linker.de_abc_read import read as source_read
                def read_source(manifest,operation_id):
                    def point(w):return dict(S=manifest["S"],F=manifest["F"],L=1,W=w,V=manifest["V"])
                    target=dict(kind="coordinate_range",start=point(1),end=point(manifest["size"]+1))
                    return source_read(target,manifest,operation_id,coordinate_version="byte-gap/fixture",binding_token="binary/fixture",session=sess)
                self.assertEqual(read_source(m,"source-r0")["data"],data)
            out=port.replace(m,"tag",doc(w=9),lookup,read_id="r1",write_id="w1")
            self.assertEqual(out["status"],"COMMITTED")
            self.assertEqual(g.inspect("S","F")["V"],out["manifest"]["V"])
            # Signed beta imports external provenance. No automatic creator grant.
            with self.assertRaises(Fault) as denied:
                port.read(out["manifest"],"tag","r2")
            self.assertEqual(denied.exception.code,"ACCESS_DENIED")
            if source_adapter:
                with self.assertRaises(Fault) as rejected:read_source(out["manifest"],"source-r2")
                self.assertEqual(rejected.exception.code,"ACCESS_DENIED")
            with self.assertRaises(Fault):port.replace(m,"tag",doc(w=3),lookup,read_id="r3",write_id="w3")
            # Isolated test owner explicitly takes over the NEW origin, not a DE/Agent action.
            origin=out["manifest"]["next_origin"]-1
            if use_owner_ec:
                import time
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
                from linker.apm_owner import apply
                from linker.apm_owner_wire import DOMAIN
                from security_wire import canonical
                owner=Ed25519PrivateKey.generate()
                pub=owner.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                with g.db(True) as db:
                    db.execute("INSERT INTO apm_owner_authority VALUES(1,?,?,?,1)",("signed-test",1,pub))
                current=g.inspect("S","F");now=int(time.time())
                approval=dict(contract="owner-approval/1",deployment="signed-test",key_epoch=1,
                    S="S",F="F",V=current["V"],I=current["I"],P=current["P"],origin=origin,
                    start=0,end=out["bytes"],permission="1000_auto",nonce=secrets.token_hex(16),
                    issued=now,expires=now+30)
                apply(g,approval,owner.sign(DOMAIN+canonical(approval)).hex())
            else:
                from linker.abc_apm_fixture import fixture_takeover
                fixture_takeover(g,"S","F",origin,0,out["bytes"],"1000_auto")
            current=g.inspect("S","F")
            self.assertEqual(port.read(current,"tag","r4"),doc(w=9))
            if source_adapter:self.assertEqual(json.loads(read_source(current,"source-r4")["data"]),doc(w=9))
            auth.revoke()
            with self.assertRaises(Fault) as revoked:port.read(current,"tag","r5")
            self.assertEqual(revoked.exception.code,"SESSION_REVOKED")
            if source_adapter:
                with self.assertRaises(Fault) as rejected:read_source(current,"source-r5")
                self.assertEqual(rejected.exception.code,"SESSION_REVOKED")


class MountConcurrentCache(unittest.TestCase):
    """Deterministic interleaving; both plugins must reject stale completion."""
    def exercise(self, cls, kind, denied=False):
        with tempfile.TemporaryDirectory() as t:
            from unittest.mock import patch
            runner=Runner(kind)
            port=MountPort(runner,fixture=True)
            store=cls(Path(t)/(kind+"-mount-fixture.sqlite3"),port,fixture=True)
            store.mount("s","L","source","",FMT,lookup)
            original=port.read
            def interleave(*args,**kwargs):
                # Outer read captures an old snapshot; inner read publishes a newer one.
                old=original(*args,**kwargs)
                runner.raw=json.dumps(doc(kind,w=9)).encode()
                runner.version="b"*64
                with patch.object(port,"read",side_effect=original):
                    self.assertEqual(store.read("s","L",lookup),doc(kind,w=9))
                if denied:
                    raise Fault("ACCESS_DENIED","late denial")
                return old
            with patch.object(port,"read",side_effect=interleave):
                with self.assertRaises(Fault) as err:
                    store.read("s","L",lookup)
                self.assertEqual(err.exception.code,
                                 "ACCESS_DENIED" if denied else "CACHE_CONFLICT")
            with store.db() as db:
                row=db.execute("SELECT identity,body FROM cache WHERE scope=? AND id=?",("s","L")).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(json.loads(row[0])["version"],"b"*64)
            self.assertEqual(json.loads(row[1]),doc(kind,w=9))

    def test_tag_stale_completion(self):
        self.exercise(D,"tag")

    def test_grammar_stale_completion(self):
        from plugins.E.mounted_lists import MountedLists as E
        self.exercise(E,"grammar")

    def test_tag_late_denial(self):
        self.exercise(D,"tag",True)

    def test_grammar_late_denial(self):
        from plugins.E.mounted_lists import MountedLists as E
        self.exercise(E,"grammar",True)

