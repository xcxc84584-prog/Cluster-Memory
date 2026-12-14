import sqlite3,unittest
from common import Fault
from maincore import de_watch_store as q

class WatchQueue(unittest.TestCase):
    def setUp(self):
        self.c=sqlite3.connect(":memory:");self.addCleanup(self.c.close);q.schema(self.c)
    def obs(self,stamp,gen=1,now=100):
        return q.observe(self.c,"scope","i",gen,stamp,1000,now=now)
    def test_coalescing_and_supersession(self):
        self.assertTrue(self.obs([1,1,1]))
        self.assertFalse(self.obs([1,1,1]))
        a=q.claim(self.c,"scope",now=100)
        self.assertTrue(self.obs([1,1,2]))
        with self.assertRaises(Fault):q.check(self.c,"scope",a,now=100)
        b=q.claim(self.c,"scope",now=100)
        self.assertNotEqual(a["operation_id"],b["operation_id"])
        q.finish(self.c,"scope",b,"KEEP","VERIFIED",now=100)
        self.assertFalse(self.obs([1,1,2]))
        self.assertIsNone(q.claim(self.c,"scope",now=100))
    def test_lease_recovery_and_backoff(self):
        self.obs([1,1,1]);a=q.claim(self.c,"scope",now=100)
        self.assertIsNone(q.claim(self.c,"scope",now=101))
        b=q.claim(self.c,"scope",now=161)
        self.assertEqual(a["operation_id"],b["operation_id"])
        with self.assertRaises(Fault):q.finish(self.c,"scope",a,"KEEP","VERIFIED",now=161)
        q.finish(self.c,"scope",b,"RETRY","ACCESS_DENIED",now=161)
        self.assertIsNone(q.claim(self.c,"scope",now=162))
        self.assertIsNotNone(q.claim(self.c,"scope",now=165))
    def test_scope_and_generation(self):
        self.obs([1,1,1],2)
        self.assertIsNone(q.claim(self.c,"other",now=100))
        with self.assertRaises(Fault):self.obs([1,1,1],1)
        self.assertEqual(q.stats(self.c,"scope",now=100)["states"],{"PENDING":1})
        self.assertEqual(q.stats(self.c,"scope",now=1000)["states"],{})
