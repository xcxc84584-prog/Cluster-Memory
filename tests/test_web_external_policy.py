"""Real signed Owner -> MainCore -> G read regression, no mock policy."""
import hashlib,json,os,tempfile,unittest,base64,sqlite3,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from common import call,Fault
import security_client as auth
from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask
from plugins.OwnerBroker.external_review import prepare_patch,inspect
from plugins.OwnerBroker.tasks.OB_T002 import ReadReview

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
    def allow_policy(self):
        self.replace([self.row(self.folder,"folder","1000_auto"),self.row(self.private,"file","1000_allow")])
        return dict(storage_id="alias",resource="",offset=0,length=3,delivery="DD")
    def review(self,params,session=None):
        self.denied("APPROVAL_REQUIRED","native.read",params,session)
        host=ReadReview(call,self.key)
        rows=host.list()
        self.assertTrue(rows)
        return host,rows[-1]
    def decide(self,host,row,decision="approve"):
        return host.AE(row["review_id"],row["digest"],decision,lambda:True)
    def test_one_shot_exact_read_scope_and_no_key_bypass(self):
        p=self.allow_policy()
        host,row=self.review(p)
        self.assertEqual(row["request"]["path"],str(self.private))
        self.assertEqual(row["request"]["length"],3)
        self.assertNotIn("secret",str(row))
        self.assertEqual(len(host.list()),1)
        with self.assertRaises(Fault) as err:
            ReadReview(call,Ed25519PrivateKey.generate()).list()
        self.assertEqual(err.exception.code,"ACCESS_DENIED")
        with self.assertRaises(Fault):
            call("B","read-review.decide",{"review_id":row["review_id"]},session=auth.session())
        self.assertEqual(self.decide(host,row)["state"],"approved")
        with self.assertRaises(Fault):self.decide(host,row)
        self.denied("APPROVAL_REQUIRED","native.read",dict(p,offset=1))
        self.denied("APPROVAL_REQUIRED","native.read",dict(p,storage_id="folder",resource="private.txt"))
        self.denied("APPROVAL_REQUIRED","native.read",dict(p,delivery="UD",delivery_id="deferred"))
        self.assertEqual(base64.b64decode(self.signed("native.read",p)["data"]),b"pri")
        self.denied("APPROVAL_REQUIRED","native.read",p)
    def test_concurrent_consumption_exactly_once(self):
        p=self.allow_policy();host,row=self.review(p)
        self.decide(host,row)
        session=auth.session()
        def attempt(_):
            try:return base64.b64decode(self.signed("native.read",p,session)["data"])
            except Fault as exc:return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(attempt,range(2)))
        self.assertCountEqual(out,[b"pri","APPROVAL_REQUIRED"])
    def test_denied_changed_expired_and_stale_session(self):
        p=self.allow_policy()
        host,row=self.review(p)
        self.assertEqual(self.decide(host,row,"deny")["state"],"denied")
        self.denied("ACCESS_DENIED","native.read",p)
        changed=dict(p,offset=1)
        host,row=self.review(changed)
        self.private.write_bytes(b"new data and size")
        with self.assertRaises(Fault) as err:self.decide(host,row)
        self.assertEqual(err.exception.code,"REVISION_CHANGED")
        expired=dict(p,offset=2);host=ReadReview(call,self.key)
        self.denied("APPROVAL_REQUIRED","native.read",expired)
        row=next(x for x in host.list() if x["request"]["offset"]==2)
        # Fault injection: expire one durable row without sleeping.
        with sqlite3.connect(self.root/"state"/"maincore.db") as db:
            db.execute("UPDATE external_read_review SET expires=? WHERE id=?",(time.time()-1,row["review_id"]))
        with self.assertRaises(Fault) as err:self.decide(host,row)
        self.assertEqual(err.exception.code,"PERMIT_EXPIRED")
        stale=dict(p,offset=3)
        self.denied("APPROVAL_REQUIRED","native.read",stale)
        row=next(x for x in host.list() if x["request"]["offset"]==3)
        self.decide(host,row)
        session=auth.session()
        auth.open_session("1110")
        self.denied("APPROVAL_REQUIRED","native.read",stale)
        # A signed approval for the old session cannot migrate to the new one.
        self.replace([self.row(self.private,"file","0000_auto")])
        self.denied("POLICY_CHANGED","native.read",stale,session)
        self.denied("ACCESS_DENIED","native.read",stale)
    def test_agent_provenance_create_replace_delete_and_recovery(self):
        self.replace([self.row(self.folder,"folder","1101_agent")])
        auth.open_session("1111")
        def req(name,**fields):return dict(storage_id="folder",resource=name,**fields)
        def encode(data):return base64.b64encode(data).decode("ascii")
        def sha(data):return hashlib.sha256(data).hexdigest()
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="folder",resource="public.txt",length=64))
        self.denied("ACCESS_DENIED","native.replace",req("public.txt",expected_sha256=sha(b"public"),data=encode(b"fake")))
        self.denied("ACCESS_DENIED","native.delete",req("public.txt",expected_sha256=sha(b"public")))
        self.denied("DESTINATION_EXISTS","native.create",req("public.txt",data=encode(b"fake")))
        self.denied("INVALID_RESOURCE","native.create",req("../escape.txt",data=encode(b"fake")))
        self.denied("INVALID_REQUEST","native.create",req("fake.txt",data=encode(b"fake"),agent_created=True))
        made=self.signed("native.create",req("created.txt",data=encode(b"created")))
        self.assertTrue(made["agent_created"])
        self.assertEqual(self.read("folder","created.txt"),b"created")
        self.assertEqual(self.signed("native.revision",req("created.txt"))["sha256"],sha(b"created"))
        auth.open_session("1111")
        self.assertEqual(self.read("folder","created.txt"),b"created")
        self.denied("VERSION_CONFLICT","native.replace",req("created.txt",expected_sha256=sha(b"wrong"),data=encode(b"updated")))
        changed=self.signed("native.replace",req("created.txt",expected_sha256=sha(b"created"),data=encode(b"updated")))
        self.assertTrue(changed["agent_created"])
        self.assertEqual((Path(changed["recovery"])/"previous.bin").read_bytes(),b"created")
        self.assertEqual(self.read("folder","created.txt"),b"updated")
        auth.open_session("1110")
        self.denied("ACCESS_DENIED","native.delete",req("created.txt",expected_sha256=sha(b"updated")))
        auth.open_session("1111")
        deleted=self.signed("native.delete",req("created.txt",expected_sha256=sha(b"updated")))
        self.assertEqual(deleted["state"],"quarantined")
        self.assertFalse((self.folder/"created.txt").exists())
        self.assertEqual((Path(deleted["recovery"])/"previous.bin").read_bytes(),b"updated")
        self.denied("ACCESS_DENIED","space.mount",dict(storage_id="recovery",source=deleted["recovery"]))
        self.assertEqual(self.public.read_bytes(),b"public")
        self.signed("native.create",req("tampered.txt",data=encode(b"own")))
        (self.folder/"tampered.txt").write_bytes(b"external modification")
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="folder",resource="tampered.txt",length=64))
        self.denied("ACCESS_DENIED","native.replace",req("tampered.txt",expected_sha256=sha(b"external modification"),data=encode(b"takeover")))
    def test_external_auto_cas_and_delete_ceiling(self):
        def req(**fields):return dict(storage_id="folder",resource="public.txt",**fields)
        def sha(x):return hashlib.sha256(x).hexdigest()
        self.denied("ACCESS_DENIED","native.replace",req(expected_sha256=sha(b"public"),data="eA=="))
        self.replace([self.row(self.folder,"folder","1101_auto")])
        # Explicit external D does not expand the unrelated MainCore ceiling.
        self.assertEqual(call("MainCore","policy.get",{})["max_rwxd"],"1110")
        auth.open_session("1111")
        p=req(expected_sha256=sha(b"public"),data="eA==")
        session=auth.session()
        def attempt(_):
            try:return self.signed("native.replace",p,session)["state"]
            except Fault as e:return e.code
        with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(attempt,range(2)))
        self.assertCountEqual(out,["committed","VERSION_CONFLICT"])
        self.assertEqual(self.public.read_bytes(),b"x")
        self.assertFalse(self.signed("native.revision",req())["agent_created"])
        gone=self.signed("native.delete",req(expected_sha256=sha(b"x")))
        self.assertEqual((Path(gone["recovery"])/"previous.bin").read_bytes(),b"x")
        self.replace([self.row(self.folder,"folder","1000_auto")])
        with self.assertRaises(Fault):auth.open_session("1111")
    def test_unsupported_modes_wrong_state_and_empty_overlay(self):
        for permission in ("0010_auto","0100_allow","0001_allow","1000_auto+1000_agent"):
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
