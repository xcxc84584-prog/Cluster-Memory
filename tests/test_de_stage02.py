import tempfile,unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from plugins.D.index_store import IndexStore as D
from plugins.E.index_store import IndexStore as E

V="a"*64
def p(l):return dict(kind="coordinate",point=dict(S="S",F="F",L=l,W=1,V=V))
def r(a,b):return dict(kind="coordinate_range",start=p(a)["point"],end=p(b)["point"])
def ref(rev=1):return dict(id="auth",revision=rev)
def items(l=2):return [dict(id="a",element=p(l)),dict(id="b",element=r(10,20))]
def tag(l=2,rev=1):return dict(declaration=ref(rev),data=items(l))
def grammar(l=2):return dict(key=r(1,8),data=items(l),describe=[dict(target="b",declaration=ref())])
class Stage02(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.d=D(self.root/"D-fixture.sqlite3",fixture=True)
        self.e=E(self.root/"E-fixture.sqlite3",fixture=True)
        for s in (self.d,self.e):s.declare("s","decl","auth","AUTH","test declaration")
    def fault(self,code,fn):
        with self.assertRaises(Fault) as cm:fn()
        self.assertEqual(cm.exception.code,code)
    def test_fixture_only(self):
        self.fault("NOT_READY",lambda:D(self.root/"D-fixture.sqlite3"))
    def test_d_create_read_reverse_reopen(self):
        self.assertEqual(self.d.put("s","create","i",tag())["generation"],1)
        d=D(self.root/"D-fixture.sqlite3",fixture=True)
        self.assertEqual(d.get("s","i")["body"],tag())
        self.assertEqual(len(d.query("s",ref())["items"]),1)
        self.assertEqual(len(d.reverse("s","S","F",V)["items"]),2)
    def test_missing_declaration(self):
        self.fault("DECLARATION_INACTIVE",lambda:self.d.put("s","x","i",tag(rev=9)))
        self.assertIsNone(self.d.get("s","i"))
        self.assertFalse(self.d.reverse("s","S","F",V)["items"])
    def test_scope_isolation(self):
        self.d.put("s","c","i",tag())
        self.assertIsNone(self.d.get("other","i"))
        self.assertFalse(self.d.query("other",ref())["items"])
        self.fault("DECLARATION_INACTIVE",lambda:self.d.put("other","c","i",tag()))
    def test_idempotency(self):
        a=self.d.put("s","c","i",tag())
        self.assertEqual(a,self.d.put("s","c","i",tag()))
        self.fault("OPERATION_CONFLICT",lambda:self.d.put("s","c","i",tag(3)))
    def test_update_delete_no_aba(self):
        self.d.put("s","c","i",tag())
        self.d.put("s","u","i",tag(9),1)
        self.fault("GENERATION_CONFLICT",lambda:self.d.delete("s","del","i",1))
        self.assertEqual(self.d.get("s","i")["body"],tag(9))
        self.d.delete("s","del","i",2)
        self.assertFalse(self.d.reverse("s","S","F",V)["items"])
        self.fault("INSTANCE_CONFLICT",lambda:self.d.put("s","again","i",tag()))
    def test_declaration_revision_revoke(self):
        self.d.put("s","c","i",tag())
        self.d.revise("s","rev","auth",1,"new")
        self.assertEqual(len(self.d.query("s",ref())["items"]),1)
        self.fault("DECLARATION_INACTIVE",lambda:self.d.put("s","new","j",tag()))
        self.d.put("s","new","j",tag(rev=2))
        self.d.deactivate("s","revoke",ref(),"REVOKED")
        self.assertIsNone(self.d.get("s","i"))
        self.assertIsNotNone(self.d.get("s","j"))
        self.assertFalse(self.d.query("s",ref())["items"])
    def test_grammar_key_and_describe(self):
        self.e.put("s","c","i",grammar())
        self.e.put("s","c2","j",grammar(4))
        self.assertEqual(len(self.e.query("s",r(1,8))["items"]),2)
        self.assertEqual(len(self.e.query("s",p(3),"CONTAINS")["items"]),2)
        self.assertFalse(self.e.query("s",p(8),"OVERLAP")["items"])
        self.assertEqual({x["role"] for x in self.e.reverse("s","S","F",V)["items"]},{"KEY","DATA"})
        self.e.put("s","u","i",grammar(9),1)
        self.assertEqual(self.e.get("s","i")["body"]["describe"],grammar()["describe"])
    def test_atomic_rollback(self):
        self.d.put("s","c","i",tag())
        with self.d.db() as db:
            db.execute("CREATE TRIGGER fail_coord BEFORE INSERT ON coord BEGIN SELECT RAISE(ABORT,'injected'); END")
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):self.d.put("s","u","i",tag(9),1)
        self.assertEqual(self.d.get("s","i")["body"],tag())
        self.assertEqual(len(self.d.reverse("s","S","F",V)["items"]),2)
        with self.d.db() as db:db.execute("DROP TRIGGER fail_coord")
        self.assertEqual(self.d.put("s","u","i",tag(9),1)["generation"],2)
    def test_concurrent_cas(self):
        self.d.put("s","c","i",tag())
        def work(n):
            try:self.d.put("s","u"+str(n),"i",tag(n+3),1);return "OK"
            except Fault as e:return e.code
        with ThreadPoolExecutor(max_workers=4) as pool:result=list(pool.map(work,range(4)))
        self.assertEqual(result.count("OK"),1)
        self.assertEqual(result.count("GENERATION_CONFLICT"),3)
    def test_pagination(self):
        for n in range(5):self.d.put("s","c"+str(n),str(n),tag())
        cursor="";out=[]
        while cursor is not None:
            page=self.d.query("s",ref(),after=cursor,limit=2)
            out.extend(x["id"] for x in page["items"]);cursor=page["next"]
        self.assertEqual(out,list("01234"))
