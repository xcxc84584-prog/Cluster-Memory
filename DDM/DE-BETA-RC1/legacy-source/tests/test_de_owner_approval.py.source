"""Owner EC regression: isolated fixture state, not real administrator provisioning."""
import secrets
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from common import Fault
from linker.abc_apm_fixture import run
from linker.apm_owner import apply
from linker.apm_owner_wire import DOMAIN
from security_wire import canonical
import test_abc_stage_snapshot as snapshots

class OwnerApproval(unittest.TestCase):
    def setUp(self):
        self.x=snapshots.SnapshotTests()
        self.x.setUp();self.addCleanup(self.x.doCleanups)
        self.g=self.x.g
        m=self.x.seed()
        payload=b"new-data"
        raw=self.x.raw(m,"UPDATE",0,8,payload)
        token=self.g.fixture_request("a","s",raw,100)
        source=self.g.fixture_source("a","s",raw,payload,"external",100)
        self.m=run(self.g,"a","s",raw,token,payload,source,100)["manifest"]
        self.o=self.m["next_origin"]-1
        self.key=Ed25519PrivateKey.generate()
        self.provision()
    def provision(self):
        public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        with self.g.db(True) as c:
            c.execute("INSERT INTO apm_owner_authority VALUES(1,?,?,?,1)",("isolated-test",1,public))
    def body(self,**changes):
        m=self.g.inspect("S","F")
        b=dict(contract="owner-approval/1",deployment="isolated-test",key_epoch=1,
               S="S",F="F",V=m["V"],I=m["I"],P=m["P"],origin=self.o,
               start=0,end=8,permission="1000_auto",nonce=secrets.token_hex(16),
               issued=100,expires=130)
        b.update(changes);return b
    def sign(self,b,key=None):
        return (key or self.key).sign(DOMAIN+canonical(b)).hex()
    def call(self,b,signature=None,clock=lambda:100):
        return apply(self.g,b,signature or self.sign(b),clock=clock)
    def fault(self,code,fn,*args,**kwargs):
        with self.assertRaises(Fault) as err:fn(*args,**kwargs)
        self.assertEqual(err.exception.code,code)
    def read(self):
        return self.x.snap(self.x.raw(self.g.inspect("S","F"),"READ",0,8))
    def test_approve_revoke(self):
        self.fault("ACCESS_DENIED",self.read)
        out=self.call(self.body());self.assertEqual(out["P"],self.m["P"]+1)
        self.assertEqual(self.read()["data"],b"new-data")
        self.call(self.body(permission="0000_auto"))
        self.fault("ACCESS_DENIED",self.read)
    def test_signature_tamper_and_wrong_key(self):
        b=self.body();sig=self.sign(b)
        self.fault("INVALID_SIGNATURE",self.call,dict(b,end=7),sig)
        self.fault("INVALID_SIGNATURE",self.call,b,self.sign(b,Ed25519PrivateKey.generate()))
        self.assertEqual(self.g.inspect("S","F"),self.m)
    def test_wrong_deployment_key_epoch_and_disabled(self):
        self.fault("ACCESS_DENIED",self.call,self.body(deployment="other"))
        self.fault("ACCESS_DENIED",self.call,self.body(key_epoch=2))
        with self.g.db(True) as c:c.execute("UPDATE apm_owner_authority SET active=0 WHERE slot=1")
        self.fault("ACCESS_DENIED",self.call,self.body())
    def test_missing_authority(self):
        with self.g.db(True) as c:c.execute("DELETE FROM apm_owner_authority")
        self.fault("NOT_INITIALIZED",self.call,self.body())
    def test_replay_stale_cas(self):
        b=self.body();other=self.body();self.call(b)
        self.fault("REPLAY",self.call,b)
        self.fault("VERSION_CONFLICT",self.call,other)
    def test_time_and_late_rollback(self):
        self.fault("PERMIT_EXPIRED",self.call,self.body(),clock=lambda:99)
        self.fault("PERMIT_EXPIRED",self.call,self.body(),clock=lambda:130)
        b=self.body();ticks=iter((100,130))
        self.fault("PERMIT_EXPIRED",self.call,b,clock=lambda:next(ticks))
        self.assertEqual(self.g.inspect("S","F"),self.m)
        with self.g.db() as c:
            self.assertIsNone(c.execute("SELECT 1 FROM apm_owner_receipt WHERE nonce=?",(b["nonce"],)).fetchone())
        self.fault("ACCESS_DENIED",self.read)
        self.call(b)
    def test_scope_and_permission(self):
        self.fault("ACCESS_DENIED",self.call,self.body(permission="1101_auto"))
        self.fault("ACCESS_DENIED",self.call,self.body(origin=1))
        self.fault("OUT_OF_BOUNDS",self.call,self.body(end=9))
        self.call(self.body(end=4))
        self.fault("ACCESS_DENIED",self.read)
    def test_revoke_during_snapshot(self):
        self.call(self.body())
        r=self.x.raw(self.g.inspect("S","F"),"READ",0,8)
        def hook(phase):
            if phase=="snapshot_authorized":self.call(self.body(permission="0000_auto"))
        self.fault("VERSION_CONFLICT",self.x.snap,r,hook=hook)
        self.fault("ACCESS_DENIED",self.read)

    def test_missing_live_origin_range(self):
        from linker.abc_apm_fixture import fixture_takeover
        # Test-only explicit D permission to remove a part of the external origin.
        fixture_takeover(self.g,"S","F",self.o,0,8,"0001_auto")
        m=self.g.inspect("S","F")
        raw=self.x.raw(m,"DELETE",0,4)
        run(self.g,"a","s",raw,self.g.fixture_request("a","s",raw,100),b"",None,100)
        self.fault("MAPPING_UNAVAILABLE",self.call,self.body())
        self.call(self.body(start=4,end=8))
        current=self.g.inspect("S","F")
        self.assertEqual(self.x.snap(self.x.raw(current,"READ",0,4))["data"],b"data")

    def test_strict_body_shape(self):
        b=self.body()
        self.fault("INVALID_REQUEST",apply,self.g,list(b.items()),self.sign(b))
        extra=dict(b,actor="forged")
        self.fault("INVALID_REQUEST",self.call,extra)

    def test_gc_preserves_authority_and_receipts(self):
        from plugins.G.managed_maintenance import collect
        b=self.body();self.call(b)
        with self.g.db() as c:
            authority=c.execute("SELECT * FROM apm_owner_authority").fetchall()
            receipts=c.execute("SELECT * FROM apm_owner_receipt").fetchall()
        collect(self.g,True)
        with self.g.db(True) as c:
            self.assertEqual(c.execute("SELECT * FROM apm_owner_authority").fetchall(),authority)
            self.assertEqual(c.execute("SELECT * FROM apm_owner_receipt").fetchall(),receipts)
            c.execute("CREATE TABLE unknown_owner_extension(id INTEGER)")
        self.fault("INVALID_CONFIG",collect,self.g,True)
        self.fault("REPLAY",self.call,b)

    def test_owner_gap_expiry_rolls_back(self):
        from linker.apm_owner import apply_gap
        from linker.apm_owner_wire import GAP_DOMAIN
        b=self.body()
        for k in ("origin","start","end"):del b[k]
        b.update(contract="owner-gap/1",position=4,permission="0100_auto")
        sig=self.key.sign(GAP_DOMAIN+canonical(b)).hex()
        ticks=iter((100,130))
        self.fault("PERMIT_EXPIRED",apply_gap,self.g,b,sig,clock=lambda:next(ticks))
        self.assertEqual(self.g.inspect("S","F"),self.m)
        with self.g.db() as c:
            self.assertIsNone(c.execute("SELECT 1 FROM apm_gap WHERE s='S' AND f='F'").fetchone())
            self.assertIsNone(c.execute("SELECT 1 FROM apm_owner_receipt WHERE nonce=?",(b["nonce"],)).fetchone())
        out=apply_gap(self.g,b,sig,clock=lambda:100)
        self.assertEqual(out["P"],self.m["P"]+1)
        self.fault("REPLAY",apply_gap,self.g,b,sig,clock=lambda:100)
        self.fault("ACCESS_DENIED",self.read)
    def test_owner_gap_policy_restrictions(self):
        from linker.apm_owner import apply_gap
        from linker.apm_owner_wire import GAP_DOMAIN
        b=self.body()
        for k in ("origin","start","end"):del b[k]
        b.update(contract="owner-gap/1",position=4,permission="0100_auto")
        for fields,code in ((dict(permission="1101_auto"),"ACCESS_DENIED"),
                            (dict(position=9),"OUT_OF_BOUNDS"),
                            (dict(key_epoch=2),"ACCESS_DENIED"),
                            (dict(P=b["P"]+1),"VERSION_CONFLICT")):
            q=dict(b,**fields)
            self.fault(code,apply_gap,self.g,q,self.key.sign(GAP_DOMAIN+canonical(q)).hex(),clock=lambda:100)
        self.assertEqual(self.g.inspect("S","F"),self.m)
