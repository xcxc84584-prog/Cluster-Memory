"""Stage four sparse index correctness and local performance evidence."""
import json, os, random, sys, tempfile, subprocess, time, unittest
from pathlib import Path
from dataclasses import asdict
from plugins.F.registry import Registry, COORD_TEXT, COORD_FIXED, FError
from plugins.F.engine import Engine, Snapshot
from plugins.F.indexed import SparseIndex, batch
ROOT=Path(__file__).resolve().parents[1]

class IndexTests(unittest.TestCase):
    def setUp(self):
        self.r=Registry()
        for k in ("utf8","utf16le","utf16be"):
            self.r.bind(k+"@1.0.0",k+"@1.0.0",COORD_TEXT)
        self.e=Engine(self.r)
    def snap(self,kind,data): return Snapshot("s","f","v1",kind+"@1.0.0",len(data),data)
    def test_unicode_checkpoint_boundaries(self):
        for kind,enc in (("utf8","utf-8"),("utf16le","utf-16-le"),("utf16be","utf-16-be")):
            prefix="a"*(65535 if kind=="utf8" else 32767)
            t=prefix+"😀\r\n"+"中\r"*260+"x\nZ"
            data=t.encode(enc); s=self.snap(kind,data)
            # Independently derive legal scalar positions, including CRLF state.
            p=0; line=1; col=1; cr=False; expected={}
            for ch in t:
                if ch=="\r": line+=1; col=1; cr=True
                elif ch=="\n":
                    if not cr: line+=1
                    col=1; cr=False
                else: expected[p]=(line,col); col+=1; cr=False
                p+=len(ch.encode(enc))
            rng=random.Random(42)
            addresses=list(range(65530, min(65550,len(data))))+list(range(max(0,len(data)-24),len(data)+1))+rng.sample(list(expected),30)
            with SparseIndex(s,kind) as ix:
                rows,metrics=ix.query([(p,0) for p in addresses],workers=2)
                for p,r in zip(addresses,rows):
                    if p in expected: self.assertEqual((r.code,r.a,r.b),(0,*expected[p]))
                    else: self.assertEqual(r.code,1 if p>=len(data) else 2)
                coords=[expected[p] for p in addresses if p in expected]
                reverse,_=ix.query(coords,True,2)
                self.assertEqual([r.a for r in reverse],[p for p in addresses if p in expected])
                self.assertTrue(all(r.code==0 for r in reverse))
                self.assertLessEqual(metrics["max_scan_bytes"],65539)
    def test_invalid_and_empty(self):
        for kind,data in (("utf8",b"a\xff"),("utf16le",b"\x00\xd8"),("utf16be",b"\xd8\x00")):
            with self.assertRaises(FError) as c: SparseIndex(self.snap(kind,data),kind)
            self.assertEqual(c.exception.code,"DECODE_ERROR")
        with SparseIndex(self.snap("utf8",b""),"utf8") as ix:
            self.assertEqual(ix.query([(0,0)])[0][0].code,1)
            self.assertEqual(ix.query([(1,1)],True)[0][0].code,3)
    def test_batch_order_and_validation(self):
        s=self.snap("utf8","a😀\r\n中".encode())
        r=batch(self.e,s,COORD_TEXT,"calculate",[7,0,2,-1,7,True,99],2)
        self.assertEqual(r["success_count"],3)
        self.assertEqual([v.get("code","OK") for v in r["items"]],["OK","OK","ADDRESS_NOT_ALIGNED","ADDRESS_OUT_OF_RANGE","OK","ADDRESS_OUT_OF_RANGE","ADDRESS_OUT_OF_RANGE"])
        c=r["items"][0]["coordinate"]
        result=batch(self.e,s,COORD_TEXT,"reverse",[c,dict(c,V="old"),dict(c,L=99),{"bad":1},c],2)
        self.assertEqual([v.get("address") for v in result["items"]],[7,None,None,None,7])
        self.assertEqual(result["items"][1]["code"],"REVISION_CHANGED")
    def test_long_line_and_memory(self):
        data=b"x"*(16*1024*1024); s=self.snap("utf8",data)
        with SparseIndex(s,"utf8") as ix:
            p=len(data)-1; f,m=ix.query([(p,0)])
            self.assertEqual((f[0].a,f[0].b),(1,len(data)))
            self.assertEqual(ix.query([(1,len(data))],True)[0][0].a,p)
            self.assertLessEqual(m["max_scan_bytes"],65539)
            self.assertLessEqual(ix.index_bytes,32*1024*1024)
            print("LONG_INDEX_JSON="+json.dumps(m),flush=True)
    def test_benchmark(self):
        line=b"0123456789abcdef\n"; data=line*(1024*1024//len(line))
        s=self.snap("utf8",data); rng=random.Random(9)
        positions=[rng.randrange(len(data)//len(line))*len(line)+rng.randrange(len(line)-1) for _ in range(10000)]
        subset=positions[:128]
        t=time.perf_counter_ns(); base=[self.e.calculate(s,COORD_TEXT,p) for p in subset]; old=time.perf_counter_ns()-t
        with SparseIndex(s,"utf8") as ix:
            short,small=ix.query([(p,0) for p in subset])
            self.assertEqual([(x.a,x.b) for x in short],[(c.L,c.W) for c in base])
            a,m1=ix.query([(p,0) for p in positions],workers=1)
            b,m2=ix.query([(p,0) for p in positions],workers=2)
            self.assertEqual([(r.code,r.a,r.b) for r in a],[(r.code,r.a,r.b) for r in b])
            self.assertTrue(all(r.code==0 for r in b))
            print("BENCH_JSON="+json.dumps(dict(size=len(data),legacy_128_ns=old,index_128=small,index_10000_single=m1,index_10000_dual=m2)),flush=True)
class CLITest(unittest.TestCase):
    def test_batch_e2e(self):
        with tempfile.TemporaryDirectory() as t:
            base=Path(t); root=base/"allowed"; root.mkdir(); src=root/"a.txt"; src.write_bytes("a😀\r\n中".encode())
            inp=base/"batch.json"; env=dict(os.environ,CM_HOME=str(base/"state"),CM_TRANSPORT="oneshot",PYTHONUTF8="1")
            def cmd(*args,ok=True):
                p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=env,text=True,encoding="utf8",capture_output=True,timeout=120)
                r=json.loads(p.stdout); self.assertEqual(p.returncode==0,ok,(args,r,p.stderr))
                return r["result"] if ok else r["code"]
            cmd("init","--root",str(root)); cmd("g","space","mount","--id","sample","--source",str(src))
            fmt="builtin-local@1.0.0"
            cmd("f","function","bind","--format",fmt,"--function","utf8@1.0.0","--coordinate-version",COORD_TEXT)
            loc=["f","batch","--id","sample","--format",fmt,"--file",str(inp),"--workers","2"]
            inp.write_text(json.dumps([7,0,2,7]),encoding="utf8")
            out=cmd(*loc,"--direction","calculate")
            self.assertEqual(out["success_count"],3); self.assertEqual(out["metrics"]["workers"],2)
            c=out["items"][0]["coordinate"]; inp.write_text(json.dumps([c,dict(c,V="old"),c]),encoding="utf8")
            rev=cmd(*loc,"--direction","reverse","--binding-token",out["binding_token"])
            self.assertEqual([x.get("address") for x in rev["items"]],[7,None,7])
            self.assertEqual(rev["items"][1]["code"],"REVISION_CHANGED")
            self.assertEqual(cmd(*loc,"--direction","reverse",ok=False),"VERSION_MISMATCH")
if __name__=="__main__": unittest.main(verbosity=2)
