"""Managed DFCS timing, lease, scope and receipt regression."""
import sqlite3,unittest
from common import Fault
from linker.de_dfcs import schema,execute,check,complete,release
from linker.dfcs_schedule import due_at

class DFCSIntent(unittest.TestCase):
    def setUp(self):
        self.c=sqlite3.connect(":memory:");self.addCleanup(self.c.close);schema(self.c)
        self.pol=dict(dfcs_ud_interval=2,dfcs_max_entries=256)
    def go(self,a,b,now=100,owner="one"):
        with self.c:return execute(self.c,owner,"instance.dfcs."+a,b,1000,policy=self.pol,clock=lambda:now)
    def submit(self,id="a",mode="UD",delay=0):
        return self.go("submit",dict(id=id,mode=mode,delay=delay,request=dict(action="instance.query",body=dict(key=dict(id="auth",revision=1)))))
    def claim(self,id="a",now=102):return self.go("run",dict(id=id),now)
    def finish(self,id,claim,now=103):
        with self.c:return complete(self.c,"one",id,claim["lease"],dict(items=[]),clock=lambda:now)["dfcs"]
    def test_ud_ack_and_duplicate(self):
        x=self.submit();self.assertEqual(x["due"],102)
        self.assertTrue(self.submit()["duplicate"])
        with self.assertRaises(Fault):self.claim(now=101)
        a=self.claim();receipt=self.finish("a",a)
        with self.assertRaises(Fault):self.claim()
        with self.assertRaises(Fault):self.go("ack",dict(id="a",receipt="a"*64),103)
        b=dict(id="a",receipt=receipt["receipt"])
        self.assertFalse(self.go("ack",b,103)["duplicate"])
        self.assertTrue(self.go("ack",b,103)["duplicate"])
        self.assertIsNone(self.c.execute("SELECT intent FROM de_dfcs").fetchone()[0])
    def test_lease_timeout_and_rollback(self):
        self.submit();a=self.claim();b=self.claim(now=163)
        with self.assertRaises(Fault):self.finish("a",a,164)
        release(self.c,"one","a",a["lease"])
        receipt=self.finish("a",b,164)
        self.go("rollback",dict(id="a",receipt=receipt["receipt"]),164)
        self.assertNotEqual(self.claim(now=165)["lease"],b["lease"])
    def test_gt_order_scope_and_pools(self):
        self.submit("a","GT");self.submit("b","GT")
        with self.assertRaises(Fault):self.claim("b")
        with self.assertRaises(Fault):self.go("run",dict(id="a"),owner="other")
        a=self.claim();receipt=self.finish("a",a)
        with self.assertRaises(Fault):self.claim("b")
        self.go("ack",dict(id="a",receipt=receipt["receipt"]),103)
        self.claim("b",104)
        p=self.go("stats",{},104)["pools"]
        self.assertEqual(len(p),16);self.assertEqual(p[0]["entries"],0);self.assertEqual(p[8]["entries"],2)
    def test_capacity_and_modes(self):
        self.pol["dfcs_max_entries"]=1;self.submit()
        with self.assertRaises(Fault):self.submit("b")
        for action in ("instance.update","instance.maintain"):
            with self.assertRaises(Fault):self.go("submit",dict(id="bad",mode="GT",request=dict(action=action,body={})))
        self.assertEqual(due_at("DD",0,2,100),100)
        self.assertEqual(due_at("GT",7,2,100),107)
