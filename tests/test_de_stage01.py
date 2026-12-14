import json,random,unittest
from pathlib import Path
from common import Fault
from linker.de_wire import element,tag_instance,grammar_instance,match
from linker.rds_wire import spans,partition
from plugins.RDS.interval_oracle import difference,merge
V="a"*64
def p(l,w=1,v=V):return dict(S="S",F="F",L=l,W=w,V=v)
def P(l):return dict(kind="coordinate",point=p(l))
def R(a,b):return dict(kind="coordinate_range",start=p(a),end=p(b))
def ref():return dict(id="decl",revision=1)
def data():return [dict(id="d1",element=R(1,3)),dict(id="d2",element=P(8))]
class DEStage01(unittest.TestCase):
    def test_tag_mixed(self):
        self.assertEqual(tag_instance(dict(declaration=ref(),data=data()))["data"],data())
    def test_grammar_sparse(self):
        x=dict(key=R(1,10),data=data(),describe=[dict(target="d2",declaration=ref())])
        self.assertEqual(grammar_instance(x),x)
    def test_unknown_describe_target(self):
        with self.assertRaises(Fault):grammar_instance(dict(key=P(1),data=data(),describe=[dict(target="gone",declaration=ref())]))
    def test_empty_describe(self):
        with self.assertRaises(Fault):grammar_instance(dict(key=P(1),data=data(),describe=[]))
    def test_duplicate_data(self):
        with self.assertRaises(Fault):tag_instance(dict(declaration=ref(),data=[data()[0]]*2))
    def test_range_boundaries(self):
        for x in (R(4,4),R(5,1),dict(kind="coordinate_range",start=p(1),end=p(2,v="b"*64)),dict(kind="coordinate",point=p(True))):
            with self.assertRaises(Fault):element(x)
    def test_large_u64(self):
        self.assertEqual(element(dict(kind="coordinate",point=p("18446744073709551615")))["point"]["L"],"18446744073709551615")
    def test_modes(self):
        self.assertTrue(match(R(1,5),P(1),"CONTAINS"))
        self.assertFalse(match(R(1,5),P(5),"OVERLAP"))
        self.assertTrue(match(P(4),R(1,5),"WITHIN"))
        self.assertFalse(match(R(1,5),R(5,8),"OVERLAP"))
        self.assertTrue(match(R(1,5),R(1,5)))
        self.assertFalse(match(P(1),R(1,2)))
    def test_version_isolation(self):
        self.assertFalse(match(P(1),dict(kind="coordinate",point=p(1,v="b"*64)),"OVERLAP"))
    def test_difference(self):
        self.assertEqual(difference([(10,100)],[(30,60)]),[(10,30),(60,100)])
        self.assertEqual(difference([(30,80)],[(10,50)]),[(50,80)])
        self.assertEqual(difference([(30,80)],[(0,100)]),[])
        self.assertEqual(merge([(1,2),(2,5)]),[(1,5)])
    def test_oracle(self):
        rng=random.Random(37)
        for _ in range(1000):
            q=[tuple(sorted(rng.sample(range(32),2))) for _ in range(rng.randrange(8))]
            h=[tuple(sorted(rng.sample(range(32),2))) for _ in range(rng.randrange(8))]
            expand=lambda xs:{i for a,b in xs for i in range(a,b)}
            self.assertEqual(expand(difference(q,h)),expand(q)-expand(h))
    def test_span_validation(self):
        self.assertEqual(spans([["9007199254740992","9007199254740993"]]),[(9007199254740992,9007199254740993)])
        for x in ([[0,0]],[[True,2]],[[0,1.5]]):
            with self.assertRaises(Fault):spans(x)
    def test_partition(self):
        x=dict(kind="text",storage="S",resource="F",binding="b",version=V,scope="s")
        self.assertNotEqual(partition(x),partition(dict(x,kind="coordinate")))
        self.assertNotEqual(partition(x),partition(dict(x,version="b"*64)))
        self.assertNotEqual(partition(x),partition(dict(x,scope="other")))
    def test_disabled_manifests(self):
        for id in ("D","E","RDS"):
            base=Path("plugins")/id
            m=json.loads((base/"Plugin.json").read_text(encoding="utf8"))
            self.assertFalse(m["enabled"])
            self.assertIsNone(m["entry"])
            for t in m["tasks"]:
                self.assertTrue((base/t["file"]).is_file())
                self.assertEqual(t["components"],["AE","CP","VU","TrLog"])
