"""ABC-04C fixture tests: unified roots, non-reused origins, text summary oracle."""
import hashlib,itertools,json,os,random,subprocess,sys,tempfile,unittest
from common import Fault
from plugins.F.managed_publish import plan
from plugins.F.managed_tree import Tree
from plugins.F.managed_origin import OriginIndex
from plugins.F.managed_text import summarize,merge,ENC
from plugins.G.managed_unified import Unified
def command(op,old,p,d,data):
    return dict(S="S",F="F",operation_id=op,expected={k:old[k] for k in ("V","I","P")} if old else None,
                p=p,d=d,bytes=len(data),blob=hashlib.sha256(data).hexdigest() if data else None)
def resolve(port,m,start,end):return Tree(port).spans(m["root"],start,end)
class UnifiedFixture(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=t.name;self.g=Unified(t.name)
    def fault(self,code,fn,*a):
        with self.assertRaises(Fault) as e:fn(*a)
        self.assertEqual(e.exception.code,code)
    def edit(self,op,old,p,d,b):
        return self.g.edit(command(op,old,p,d,b),b,plan)["manifest"]
    def read(self,m):return self.g.read("S","F",m["V"],0,m["size"],resolve)
    def test_unified_reopen_history(self):
        a=self.edit("a",None,0,0,b"ABCDEFGH")
        b=self.edit("b",a,3,2,b"xy")
        self.g=Unified(self.root)
        self.assertEqual(self.read(a),b"ABCDEFGH");self.assertEqual(self.read(b),b"ABCxyFGH")
        self.assertEqual(self.g.inspect("S","F")["root"],b["root"])
        self.assertEqual(self.g.status("b")["manifest"],b)
        with self.g.db() as c:
            from plugins.G.managed_nodes import Port
            t=Tree(Port(c));i=OriginIndex(t,b["root"],b["index"])
            self.assertEqual(i.locate(1,5),5);self.assertIsNone(i.locate(1,3))
    def test_origin_no_revival(self):
        a=self.edit("a",None,0,0,b"ABC")
        b=self.edit("b",a,1,1,b"")
        c=self.edit("c",b,1,0,b"B")
        self.assertEqual(self.read(c),self.read(a))
        self.assertEqual((a["next_origin"],b["next_origin"],c["next_origin"]),(2,2,3))
        with self.g.db() as conn:
            from plugins.G.managed_nodes import Port
            t=Tree(Port(conn));i=OriginIndex(t,c["root"],c["index"])
            self.assertIsNone(i.locate(1,1));self.assertEqual(i.locate(2,0),1)
    def test_conflict_and_retry(self):
        a=self.edit("a",None,0,0,b"A")
        q=command("b",a,1,0,b"B");r=self.g.edit(q,b"B",plan)
        self.assertTrue(self.g.edit(q,b"B",plan)["replayed"])
        self.fault("OPERATION_CONFLICT",self.g.edit,command("b",a,0,1,b"C"),b"C",plan)
        self.fault("VERSION_CONFLICT",self.g.edit,command("c",a,0,1,b"C"),b"C",plan)
        self.assertEqual(self.g.inspect("S","F"),r["manifest"])
    def test_empty_and_noop(self):
        a=self.edit("a",None,0,0,b"")
        self.assertIsNone(a["root"]);self.assertEqual(self.read(a),b"")
        self.fault("INVALID_REQUEST",self.g.edit,command("b",a,0,0,b""),b"",plan)
        self.assertEqual(self.g.status("b")["status"],"UNKNOWN")
    def counts(self):
        with self.g.db() as c:return tuple(c.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in ("nodes","blobs","versions","head","receipts"))
    def crash(self,cmd,data,phase):
        script="""import json,os,sys
from plugins.G.managed_unified import Unified
from plugins.F.managed_publish import plan
p=json.load(sys.stdin)
def hook(phase):
    if phase==p['phase']:os._exit(77)
Unified(p['root']).edit(p['cmd'],bytes.fromhex(p['data']),plan,hook)
"""
        r=subprocess.run([sys.executable,"-c",script],input=json.dumps(dict(root=self.root,cmd=cmd,data=data.hex(),phase=phase)),text=True,capture_output=True,timeout=30)
        self.assertEqual(r.returncode,77,r.stderr)
    def test_crash_before_all_tables(self):
        a=self.edit("a",None,0,0,b"A");counts=self.counts()
        q=command("b",a,1,0,b"B");self.crash(q,b"B","before_commit")
        self.g=Unified(self.root)
        self.assertEqual(self.counts(),counts);self.assertEqual(self.g.inspect("S","F"),a)
        self.assertEqual(self.g.status("b")["status"],"UNKNOWN")
        b=self.g.edit(q,b"B",plan)["manifest"]
        self.assertEqual(self.read(b),b"AB");self.assertEqual(b["next_origin"],3)
    def test_crash_after_all_tables(self):
        a=self.edit("a",None,0,0,b"A")
        q=command("b",a,1,0,b"B");self.crash(q,b"B","after_commit")
        self.g=Unified(self.root);b=self.g.status("b")["manifest"]
        self.assertEqual(self.g.inspect("S","F"),b);self.assertEqual(self.read(b),b"AB")
        self.assertTrue(self.g.edit(q,b"B",plan)["replayed"])
    def test_random_committed_history(self):
        rng=random.Random(418);m=self.edit("0",None,0,0,b"start");oracle=b"start";history=[]
        for i in range(1,41):
            history.append((m,oracle))
            p=rng.randrange(len(oracle)+1);d=rng.randrange(min(4,len(oracle)-p)+1)
            data=rng.randbytes(rng.randrange(5))
            if not d and not data:data=b"x"
            m=self.edit(str(i),m,p,d,data);oracle=oracle[:p]+data+oracle[p+d:]
            self.assertEqual(self.read(m),oracle)
        for old,b in history[::5]:self.assertEqual(self.read(old),b)
class TextSummary(unittest.TestCase):
    def test_split_oracle(self):
        # Exhaustive short strings across ASCII/CR/LF/non-BMP and each scalar split.
        for enc,codec in ENC.items():
            for n in range(5):
                for chars in itertools.product(("a","\r","\n","😀"),repeat=n):
                    s="".join(chars);whole=summarize(s.encode(codec),enc)
                    for i in range(n+1):
                        a=summarize(s[:i].encode(codec),enc);b=summarize(s[i:].encode(codec),enc)
                        self.assertEqual(merge(a,b),whole)
    def test_associative(self):
        for enc,codec in ENC.items():
            for a,b,c in itertools.product(("","A","\r","\n","\r\n","😀B"),repeat=3):
                x,y,z=(summarize(v.encode(codec),enc) for v in (a,b,c))
                self.assertEqual(merge(merge(x,y),z),merge(x,merge(y,z)))
    def test_invalid_scalar(self):
        for enc,b in (("utf8",b"\xf0\x9f"),("utf16le",b"\x00\xd8"),("utf16be",b"\xd8\x00")):
            with self.assertRaises(Fault) as e:summarize(b,enc)
            self.assertEqual(e.exception.code,"INVALID_ENCODING")
if __name__=="__main__":unittest.main()
