import json,tempfile,unittest
from pathlib import Path
from common import Fault
from linker.de_file_wire import CONTRACT,MAX_BYTES,decode
from plugins.D.local_list import LocalList as D
from plugins.E.local_list import LocalList as E
V="a"*64
def p(w):return dict(kind="coordinate",point=dict(S="S",F="F",L=1,W=w,V=V))
def r(a,b):return dict(kind="coordinate_range",start=p(a)["point"],end=p(b)["point"])
def ref():return dict(id="AUTH",revision=1)
def tag():return [dict(id="i",body=dict(declaration=ref(),data=[dict(id="d",element=r(1,5))]))]
def grammar():return [dict(id="i",body=dict(key=r(1,5),data=[dict(id="d",element=p(9))],describe=[dict(target="d",declaration=ref())]))]
def lookup(x):return "ACTIVE" if x==ref() else None
class LocalFile(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name);self.d=D(self.root,fixture=True);self.e=E(self.root,fixture=True)
    def test_save_and_reopen(self):
        self.d.save("project",tag(),lookup)
        self.e.save("project",grammar(),lookup)
        self.assertEqual(D(self.root,fixture=True).load("project",lookup)["items"],tag())
        self.assertEqual(E(self.root,fixture=True).load("project",lookup)["items"],grammar())
        self.assertTrue((self.root/"project.tag.json").is_file())
        self.assertTrue((self.root/"project.grammar.json").is_file())
    def test_query(self):
        self.d.save("p",tag(),lookup);self.e.save("p",grammar(),lookup)
        self.assertEqual(self.d.query("p",ref(),lookup)["items"],tag())
        self.assertEqual(self.e.query("p",p(2),lookup,"CONTAINS")["items"],grammar())
        self.assertFalse(self.e.query("p",p(5),lookup,"CONTAINS")["items"])
        self.assertEqual(self.d.query("p",ref(),lookup)["source_identity"],"NOT_VERIFIED")
    def test_agent_authored_file(self):
        (self.root/"agent.tag.json").write_text(json.dumps(dict(contract=CONTRACT,kind="tag",items=tag())),encoding="utf8")
        self.assertEqual(self.d.load("agent",lookup)["items"],tag())
    def test_existing_declaration_required(self):
        with self.assertRaises(Fault):self.d.save("p",tag(),lambda _:None)
        self.assertFalse((self.root/"p.tag.json").exists())
        self.d.save("p",tag(),lookup)
        with self.assertRaises(Fault):self.d.load("p",lambda _:"REVOKED")
    def test_invalid_update_keeps_file(self):
        self.d.save("p",tag(),lookup)
        with self.assertRaises(Fault):self.d.save("p",tag()*2,lookup)
        self.assertEqual(self.d.load("p",lookup)["items"],tag())
    def test_no_path_escape(self):
        for n in ("../other","a/b","C:\\foo","a.json",".."):
            with self.assertRaises(Fault):self.d.save(n,tag(),lookup)
    def test_wrong_kind(self):
        self.e.save("p",grammar(),lookup)
        with self.assertRaises(Fault):decode((self.root/"p.grammar.json").read_bytes(),"tag")
    def test_invalid_json(self):
        for x in (b'{"kind":"tag","kind":"grammar"}',b'{"x":NaN}',b'\xff',b'{' ):
            with self.assertRaises(Fault):decode(x,"tag")
    def test_byte_bound(self):
        with self.assertRaises(Fault):decode(b" "*(MAX_BYTES+1),"tag")
    def test_fixture_gate(self):
        with self.assertRaises(Fault):D(self.root)
    def test_empty(self):
        self.d.save("empty",[],lookup)
        self.assertEqual(self.d.load("empty",lookup)["items"],[])
