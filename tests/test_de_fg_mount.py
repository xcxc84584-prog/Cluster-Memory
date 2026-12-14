import hashlib,json,tempfile,unittest
from pathlib import Path
from common import Fault
from linker.de_fg_mount_fixture import MountPort
from plugins.D.mounted_lists import MountedLists as D
from plugins.E.mounted_lists import MountedLists as E
from linker.de_file_wire import CONTRACT

V="a"*64; FMT="builtin-local@1.0.0"
def ref():return dict(id="AUTH",revision=1)
def p(w):return dict(kind="coordinate",point=dict(S="S",F="F",L=1,W=w,V=V))
def body(w=1):return dict(declaration=ref(),data=[dict(id="d",element=p(w))])
def doc(kind="tag",w=1):
    b=body(w) if kind=="tag" else dict(key=p(w),data=body(w)["data"],describe=[dict(target="d",declaration=ref())])
    return dict(contract=CONTRACT,kind=kind,items=[dict(id="i",body=b)])
def lookup(r):return "ACTIVE" if r==ref() else None
class Runner:
    def __init__(self,kind="tag"):
        self.raw=json.dumps(doc(kind)).encode();self.version=V;self.token="token";self.calls=[]
        self.bad=None;self.bound=True;self.online=True
    def __call__(self,*args):
        self.calls.append(args[:3])
        if not self.online:raise Fault("ACCESS_DENIED","fixture denial")
        if args[:3]==("f","binding","list"):
            return {"bindings":[dict(format_ref=FMT,coordinate_version="unicode-codepoint/1",function_id="utf8@1.0.0",binding_token=self.token)] if self.bound else []}
        if args[:2]==("f","range-verify"):
            n=int(args[args.index("--length")+1])
            return dict(verified=True,storage_id=args[args.index("--id")+1],resource_id="list.json",format_ref=FMT,offset=0,bytes=n,size=len(self.raw),revision=self.version,sha256=hashlib.sha256(self.raw[:n]).hexdigest())
        if args[:3]==("g","native","stream"):
            Path(args[args.index("--out")+1]).write_bytes(self.raw if self.bad!="bytes" else b"bad")
            if self.bad=="revision":self.version="b"*64
            if self.bad=="binding":self.token="new-token"
            return {}
        raise AssertionError(args)
class MountTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.runner=Runner();self.port=MountPort(self.runner,fixture=True)
        self.d=D(self.root/"tag-mount-fixture.sqlite3",self.port,fixture=True)
    def mount(self):return self.d.mount("s","L","source","",FMT,lookup)
    def test_mount_and_query(self):
        self.assertEqual(self.mount()["mode"],"read-only")
        self.assertEqual(self.d.query("s","L",ref(),lookup)["items"],doc()["items"])
        self.assertIn(("g","native","stream"),self.runner.calls)
    def test_source_refresh(self):
        self.mount();self.runner.raw=json.dumps(doc(w=9)).encode();self.runner.version="b"*64
        self.assertEqual(self.d.read("s","L",lookup),doc(w=9))
    def test_unmount_and_scope(self):
        self.mount()
        with self.assertRaises(Fault):self.d.read("other","L",lookup)
        self.assertTrue(self.d.unmount("s","L")["removed"])
        with self.assertRaises(Fault):self.d.read("s","L",lookup)
        self.assertEqual(self.mount()["generation"],2)
    def test_no_stale_cache_on_denial(self):
        self.mount();self.runner.online=False
        with self.assertRaises(Fault):self.d.read("s","L",lookup)
        with self.d.db() as db:self.assertEqual(db.execute("SELECT count(*) FROM cache").fetchone()[0],0)
    def test_declaration_recheck(self):
        self.mount()
        with self.assertRaises(Fault):self.d.read("s","L",lambda _:"REVOKED")
    def test_transfer_checks(self):
        for bad in ("bytes","revision","binding"):
            runner=Runner();runner.bad=bad
            with self.assertRaises(Fault):MountPort(runner,fixture=True).read("source","",FMT,"tag")
    def test_no_binding(self):
        self.runner.bound=False
        with self.assertRaises(Fault):self.mount()
    def test_grammar(self):
        e=E(self.root/"grammar-mount-fixture.sqlite3",MountPort(Runner("grammar"),fixture=True),fixture=True)
        e.mount("s","L","source","",FMT,lookup)
        self.assertEqual(e.query("s","L",p(1),lookup)["items"],doc("grammar")["items"])
    def test_gate(self):
        with self.assertRaises(Fault):MountPort(self.runner)
    def test_size(self):
        self.runner.raw=b"x"*(1024*1024+1)
        with self.assertRaises(Fault):self.mount()
