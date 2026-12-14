"""RDS bounded transaction and difference contracts, isolated SQLite."""
import base64,hashlib,sqlite3,unittest
from common import Fault
from linker.rds_session import schema,execute,reserve,preflight
from plugins.RDS.tasks.RDS_T002 import execute as filter_delivery

def page(start=0,end=6,version="a"*64,policy=1):
    raw=bytes(range(start,end))
    e=dict(contract="rds-origin/1",S="S",F="F",V=version,I=1,P=policy,binding="binary/fixture",
           spans=[dict(origin=1,start=start,end=end)],sha256=hashlib.sha256(raw).hexdigest())
    return dict(items=[dict(id="i",data=[dict(id="d",bytes=len(raw),encoding="base64",
               data=base64.b64encode(raw).decode(),origin_evidence=e,elements=[])])],next=None)

class RdsLedger(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:");self.addCleanup(self.db.close);schema(self.db)
        self.sid=self.ctl("begin",{})["session"]
    def ctl(self,action,body,now=100,owner="owner"):
        with self.db:return execute(self.db,owner,"instance.rds."+action,body,1000,clock=lambda:now)
    def query(self,result,now=100,owner="owner"):
        with self.db:return reserve(self.db,owner,self.sid,result,clock=lambda:now)
    def receipt(self,out):
        return {k:out["rds"][k] for k in ("session","receipt","digest")}
    def test_ack_only_commits_difference(self):
        a=self.query(page(0,4))
        self.assertEqual(a["rds"]["delivered_bytes"],4)
        with self.assertRaises(Fault):self.query(page(2,6))
        self.ctl("ack",self.receipt(a))
        self.assertEqual(self.ctl("ack",self.receipt(a))["state"],"ACKED")
        b=self.query(page(2,6))
        d=b["items"][0]["data"][0]
        self.assertEqual(d["delivered_bytes"],2)
        self.assertEqual(base64.b64decode(d["delivery"][0]["data"]),bytes([4,5]))
        self.assertEqual((d["delivery"][0]["start"],d["delivery"][0]["end"]),(4,6))
        self.assertEqual(d["bytes"],4)
        self.ctl("ack",self.receipt(b))
        self.assertEqual(self.query(page())["rds"]["suppressed_bytes"],6)
    def test_rollback_and_timeout_do_not_commit(self):
        a=self.query(page())
        self.ctl("rollback",self.receipt(a))
        self.assertEqual(self.ctl("rollback",self.receipt(a))["state"],"ROLLED_BACK")
        b=self.query(page())
        self.assertEqual(b["rds"]["delivered_bytes"],6)
        c=self.query(page(),now=161)
        self.assertEqual(c["rds"]["delivered_bytes"],6)
        with self.assertRaises(Fault):self.ctl("ack",self.receipt(b),now=161)
        self.ctl("ack",self.receipt(c),now=161)
    def test_owner_receipt_and_revision_isolation(self):
        a=self.query(page())
        with self.assertRaises(Fault):self.ctl("ack",self.receipt(a),owner="other")
        with self.assertRaises(Fault):self.ctl("ack",dict(self.receipt(a),digest="b"*64))
        self.ctl("ack",self.receipt(a))
        b=self.query(page(policy=2));self.assertEqual(b["rds"]["delivered_bytes"],6)
        self.ctl("ack",self.receipt(b))
        c=self.query(page(version="b"*64));self.assertEqual(c["rds"]["delivered_bytes"],6)
        self.ctl("end",dict(session=self.sid))
        with self.assertRaises(Fault):self.query(page())
    def test_duplicate_within_page_and_hash_validation(self):
        p=page()
        from copy import deepcopy
        second=deepcopy(p["items"][0]);second["id"]="j";p["items"].append(second)
        out,delta=filter_delivery(p,{})
        self.assertEqual(out["rds"]["delivered_bytes"],6)
        self.assertEqual(out["rds"]["suppressed_bytes"],6)
        self.assertEqual(sum(len(x) for x in delta.values()),1)
        bad=page();bad["items"][0]["data"][0]["origin_evidence"]["sha256"]="a"*64
        with self.assertRaises(Fault):filter_delivery(bad,{})
