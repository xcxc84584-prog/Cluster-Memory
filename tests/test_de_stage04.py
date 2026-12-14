import tempfile,unittest,sqlite3
from pathlib import Path
from common import Fault
from linker.de_projection_fixture import project
from plugins.D.validator import Validator as D
from plugins.E.validator import Validator as E

A="a"*64; B="b"*64
def point(w,v=A,f="F"):return dict(kind="coordinate",point=dict(S="S",F=f,L=1,W=w,V=v))
def rg(a,b,v=A,f="F"):return dict(kind="coordinate_range",start=point(a,v,f)["point"],end=point(b,v,f)["point"])
def ref():return dict(id="auth",revision=1)
def tag(*es):return dict(declaration=ref(),data=[dict(id="d"+str(i),element=e) for i,e in enumerate(es)])
def grammar(key,*es):return dict(key=key,data=tag(*es)["data"],describe=[dict(target="d0",declaration=ref())])
def ctx(now,old=None,v=B,complete=True,f="F",anchor=A):return dict(S="S",F=f,anchor=anchor,current=v,binding="binary/fixture",coordinate_version="byte-gap/fixture",old_extents=old if old is not None else [[1,0,8]],current_extents=now,complete=complete)
class Stage04(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name)
        self.d=D(self.root/"D-fixture.sqlite3",fixture=True)
        self.e=E(self.root/"E-fixture.sqlite3",fixture=True)
        for s in (self.d,self.e):s.declare("s","dec","auth","AUTH","test")
    def queue(self,s,body):
        s.put("s","create","i",body)
        s.enqueue("s","event","S","F")
    def test_native_projection(self):
        moved=ctx([[2,0,2],[1,0,8]])
        self.assertEqual(project(point(3),moved)["elements"],[point(5,B)])
        q=project(rg(1,9),ctx([[1,0,4],[2,0,2],[1,4,4]]))
        self.assertEqual(q["state"],"SURVIVES")
        self.assertEqual(q["elements"],[rg(1,5,B),rg(7,11,B)])
        self.assertEqual(project(point(3),ctx([[1,0,2],[1,3,5]]))["state"],"DELETED")
    def test_unknown_never_deleted(self):
        self.queue(self.d,tag(point(3)))
        self.assertIsNone(self.d.get("s","i"))
        for c in (None,ctx([],complete=False),ctx([],anchor=B),ctx([[1,0,8],[1,0,8]])):
            self.assertEqual(self.d.tick("s",lambda _:c)[0]["state"],"RETRY")
        self.assertIsNotNone(self.d.snapshot("s","i"))
        self.assertEqual(self.d.pending("s")[0]["attempts"],4)
    def test_delete_all_preserves_declaration(self):
        self.queue(self.d,tag(point(3)))
        self.assertEqual(self.d.tick("s",lambda _:ctx([[1,0,2]]))[0]["state"],"DELETE")
        self.assertFalse(self.d.pending("s"))
        self.assertEqual(len(self.d.declarations("s")),1)
        self.assertFalse(self.d.reverse("s","S","F",A)["items"])
        with self.assertRaises(Fault):self.d.put("s","new","i",tag(point(1)))
    def test_partial_and_split(self):
        self.queue(self.d,tag(rg(1,9),point(4)))
        q=self.d.tick("s",lambda _:ctx([[1,0,3],[2,0,1],[1,4,4]]))[0]
        self.assertEqual(q["state"],"REPAIR")
        i=self.d.get("s","i")
        self.assertEqual(i["generation"],2)
        self.assertEqual([x["element"] for x in i["body"]["data"]],[rg(1,4,B),rg(5,9,B)])
        self.assertFalse(self.d.reverse("s","S","F",A)["items"])
        self.assertEqual(len(self.d.reverse("s","S","F",B)["items"]),2)
    def test_grammar_split_describe_and_key(self):
        self.queue(self.e,grammar(point(1),rg(1,9),point(4)))
        q=self.e.tick("s",lambda _:ctx([[1,0,3],[2,0,1],[1,4,4]]))[0]
        self.assertEqual(q["state"],"REPAIR")
        body=self.e.get("s","i")["body"]
        self.assertEqual(body["key"],point(1,B))
        self.assertEqual({b["target"] for b in body["describe"]},{x["id"] for x in body["data"]})
        self.assertEqual(len(body["describe"]),2)
    def test_key_deletion(self):
        self.queue(self.e,grammar(point(4),point(1)))
        self.assertEqual(self.e.tick("s",lambda _:ctx([[1,0,3],[1,4,4]]))[0]["state"],"DELETE")
        self.assertFalse(self.e.pending("s"))
    def test_key_split_quarantine(self):
        self.queue(self.e,grammar(rg(1,9),point(1)))
        self.assertEqual(self.e.tick("s",lambda _:ctx([[1,0,3],[2,0,1],[1,3,5]]))[0]["reason"],"KEY_IDENTITY_CHANGED")
        self.assertIsNotNone(self.e.snapshot("s","i"))
    def test_describe_loss_quarantine(self):
        self.queue(self.e,grammar(point(1),point(4),point(1)))
        self.assertEqual(self.e.tick("s",lambda _:ctx([[1,0,3],[1,4,4]]))[0]["reason"],"DESCRIBE_REQUIRED")
        self.assertIsNotNone(self.e.snapshot("s","i"))
    def test_event_replay_and_restart(self):
        self.queue(self.d,tag(point(3)))
        d=D(self.root/"D-fixture.sqlite3",fixture=True)
        self.assertEqual(d.enqueue("s","event","S","F"),{"queued":1})
        self.assertEqual(d.pending("s")[0]["ticket"],1)
        self.assertEqual(d.tick("s",lambda _:ctx([[1,0,8]],v=A))[0]["state"],"KEEP")
        self.assertIsNotNone(d.get("s","i"))
    def test_event_race(self):
        self.queue(self.d,tag(point(3)))
        def provider(_):
            self.d.enqueue("s","event2","S","F")
            return ctx([])
        self.assertEqual(self.d.maintain("s","i",provider)["state"],"CONFLICT")
        self.assertEqual(self.d.pending("s")[0]["ticket"],2)
    def test_cas_race(self):
        self.queue(self.d,tag(point(3)))
        def provider(_):
            self.d.put("s","edit","i",tag(point(2)),1)
            return ctx([])
        self.assertEqual(self.d.maintain("s","i",provider)["state"],"CONFLICT")
        self.assertEqual(self.d.snapshot("s","i")[1],2)
    def test_atomic_failure(self):
        self.queue(self.d,tag(point(3)))
        with self.d.db() as db:
            db.execute("CREATE TRIGGER fail_repair BEFORE INSERT ON coord BEGIN SELECT RAISE(ABORT,'injected'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.d.tick("s",lambda _:ctx([[2,0,2],[1,0,8]]))
        self.assertEqual(self.d.snapshot("s","i")[1],1)
        self.assertEqual(self.d.pending("s")[0]["state"],"PENDING")
    def test_scope_isolation(self):
        self.queue(self.d,tag(point(3)))
        self.assertEqual(self.d.enqueue("other","event","S","F"),{"queued":0})
        self.assertFalse(self.d.pending("other"))
    def test_revoked_no_repair(self):
        self.queue(self.d,tag(point(3)))
        self.d.deactivate("s","revoke",ref(),"REVOKED")
        self.assertEqual(self.d.tick("s",lambda _:ctx([[1,0,8]]))[0]["reason"],"DECLARATION_REVOKED")
        self.assertIsNone(self.d.get("s","i"))

    def test_event_aba_after_keep(self):
        self.queue(self.d,tag(point(3)))
        def provider(_):
            self.assertEqual(self.d.maintain("s","i",lambda _:ctx([[1,0,8]],v=A))["state"],"KEEP")
            self.d.enqueue("s","new_event","S","F")
            return ctx([])
        self.assertEqual(self.d.maintain("s","i",provider)["state"],"CONFLICT")
        self.assertEqual(self.d.pending("s")[0]["ticket"],2)
    def test_same_version_inconsistent_extent(self):
        self.assertEqual(project(point(3),ctx([],v=A))["state"],"UNKNOWN")
