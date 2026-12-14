"""Pure maintenance and RDS preflight regressions."""
import sqlite3,unittest
from common import Fault
from maincore import de_maintenance as q
from plugins.de_maintenance_plan import plan
from linker.rds_origin_evidence import validate
from linker.de_instance_wire import validate as validate_instance

class MaintenanceContracts(unittest.TestCase):
    def test_superseded_ticket_cannot_finish(self):
        c=sqlite3.connect(":memory:");self.addCleanup(c.close)
        q.schema(c);key=("S","F","D","scope","id");v="a"*64
        q.begin(c,key,1,"a",v)
        q.begin(c,key,1,"b",v)
        with self.assertRaises(Fault):q.finish(c,key,1,"a",v,"REPAIRED","VERIFIED")
        q.finish(c,key,1,"b",v,"RETRY","ACCESS_DENIED")
        with self.assertRaises(Fault):q.check(c,key,1,"b",v)
        q.begin(c,key,2,"c",v)
        with self.assertRaises(Fault):q.begin(c,key,1,"d",v)
    def test_grammar_split_preserves_describe(self):
        def e(a,b,v="a"*64):
            p=dict(S="S",F="F",V=v,L=1,W=a)
            return dict(kind="coordinate_range",start=p,end=dict(p,W=b))
        ref=dict(id="ref",revision=1)
        old=dict(id="i",generation=1,body=dict(key=e(1,2),data=[dict(id="d",element=e(3,7))],
                                                describe=[dict(target="d",declaration=ref)]))
        verified=dict(id="i",generation=1,key=dict(coverage="COMPLETE",elements=[e(1,2,"b"*64)]),
                      data=[dict(id="d",elements=[e(3,4,"b"*64),e(5,8,"b"*64)])])
        new=plan("E",old,verified)
        self.assertEqual(new["data"][0]["id"],"d")
        self.assertEqual([x["target"] for x in new["describe"]],[x["id"] for x in new["data"]])
        self.assertTrue(all(x["declaration"]==ref for x in new["describe"]))
        validate_instance(dict(plugin="E",scope="s",action="instance.update",
                               body=dict(id="i",expected=1,operation_id="o",instance=new)))
        self.assertEqual(len(old["body"]["data"]),1)
    def test_origin_evidence_length_and_schema(self):
        spans=[dict(origin=1,start=0,end=1),dict(origin=1,start=1,end=3)]
        self.assertEqual(validate(spans,3),spans)
        for x,n in ((spans,4),([dict(origin=0,start=0,end=3)],3),
                    ([dict(origin=1,start=3,end=3)],1),([dict(spans[0],creator="x")],1)):
            with self.assertRaises(Fault):validate(x,n)
