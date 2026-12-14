"""Stage 8 GF data-plane, borrowed buffers, pool lifecycle and admission."""
import hashlib,json,os,subprocess,sys,tempfile,time,unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from common import Fault
from f_limits import GFBuffer,GF_CARRY_PREFIX,GF_INDEX_SLOTS,GF_INDEX_CACHE_PER_SLOT_KIB,INDEX_CACHE_KIB
from plugins.F.scan import GridScanner
from plugins.F.admission import index_slot
from plugins.F.registry import FError,COORD_TEXT
from plugins.F import paged
ROOT=Path(__file__).resolve().parents[1]
FMT="builtin-local@1.0.0"

class Native(unittest.TestCase):
    def test_pool_reuse_and_borrowed_blocks(self):
        raw=(b"a"*65535+"😀\r\n中".encode())*48
        with GridScanner("utf8",workers=1) as ref:
            expect=ref.feed(raw,True);state=ref.save()
        with GridScanner("utf8",workers=4) as sc:
            buf=GFBuffer((1<<20)+GF_CARRY_PREFIX);out=bytearray()
            for off in range(0,len(raw),1<<20):
                part=raw[off:off+(1<<20)]
                buf[GF_CARRY_PREFIX:GF_CARRY_PREFIX+len(part)]=part
                view=memoryview(buf)[GF_CARRY_PREFIX:GF_CARRY_PREFIX+len(part)]
                out.extend(sc.feed(view))
                self.assertEqual(bytes(view),part)
                del view
            out.extend(sc.feed(b"",True))
            self.assertEqual(bytes(out),expect);self.assertEqual(sc.save(),state)
            self.assertGreater(sc.pool_calls,2);self.assertGreater(sc.borrowed_blocks,2)
            self.assertEqual(sc.copied_input_bytes,0)
        with self.assertRaises(FError):sc.feed(b"a")
        sc.close()
    def test_admission(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t}):
            with ExitStack() as stack:
                self.assertEqual(len(set(stack.enter_context(index_slot()) for _ in range(GF_INDEX_SLOTS))),GF_INDEX_SLOTS)
                child=subprocess.run([sys.executable,"-c","from plugins.F.admission import index_slot; from common import Fault;\ntry:\n with index_slot(): print('unexpected')\nexcept Fault as e: print(e.code)"],cwd=ROOT,text=True,capture_output=True,timeout=20)
                self.assertEqual(child.stdout.strip(),"RUNTIME_BUSY",child.stderr)
            with index_slot():pass
            with paged.db() as c:self.assertEqual(c.execute("PRAGMA cache_size").fetchone()[0],-GF_INDEX_CACHE_PER_SLOT_KIB)
            self.assertEqual(GF_INDEX_SLOTS*GF_INDEX_CACHE_PER_SLOT_KIB,INDEX_CACHE_KIB)
    def test_g_pipe_rejects_disk(self):
        if os.name!="nt":self.skipTest("Windows native ABI")
        from plugins.G.native_bridge import copy_native
        with tempfile.TemporaryFile() as a,tempfile.TemporaryFile() as b:
            a.write(b"abc");a.flush()
            with self.assertRaises(Fault) as e:copy_native(a,b,0,3,4096,4096,2,lambda x:None,buffers=2,pipe=True)
            self.assertEqual(e.exception.code,"INVALID_RESOURCE")
            b.seek(0);self.assertEqual(b.read(),b"")
class GFIntegration(unittest.TestCase):
    def test_real_native_pipe_and_index(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/"allowed";root.mkdir()
            # 12+ MiB real text, enough blocks to reuse the native pool.
            block=b"a"*65535+"😀\r\n中".encode()
            src=root/"text.txt"; raw=block*192;src.write_bytes(raw)
            env=dict(os.environ,CM_HOME=str(Path(t)/"state"),CM_TRANSPORT="oneshot",PYTHONUTF8="1",CM_GF_ENGINE="auto",CM_F_SCAN_WORKERS="2")
            def cmd(*args,ok=True,mode=None):
                e=dict(env)
                if mode:e["CM_GF_ENGINE"]=mode
                p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=e,text=True,encoding="utf8",capture_output=True,timeout=125)
                r=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,r,p.stderr));return r["result"] if ok else r["code"]
            cmd("init","--root",str(root));cmd("g","space","mount","--id","big","--source",str(src))
            cmd("f","function","bind","--format",FMT,"--function","utf8@1.0.0","--coordinate-version",COORD_TEXT)
            loc=["--id","big","--format",FMT]
            rg=cmd("f","range-verify",*loc,"--offset","0","--length",str(len(raw)))
            self.assertEqual(rg["producer_engine"],"cpp20-pipe-pipeline")
            self.assertEqual(rg["sha256"],hashlib.sha256(raw).hexdigest());self.assertGreater(rg["producer_pipeline_profile"]["ring_bytes"],0)
            py=cmd("f","range-verify",*loc,"--offset","0","--length","128",mode="python")
            self.assertEqual(py["producer_engine"],"python-readinto");self.assertEqual(py["sha256"],hashlib.sha256(raw[:128]).hexdigest())
            r=cmd("f","index","build",*loc,"--offset","0","--length",str(len(raw)))
            self.assertTrue(r["complete"]);self.assertEqual(r["producer_engine"],"cpp20-pipe-pipeline")
            self.assertGreater(r["scan_borrowed_blocks"],2);self.assertEqual(r["scan_copied_input_bytes"],0)
            self.assertGreater(r["scan_pool_calls"],2);self.assertEqual(r["segment_sha256"],rg["sha256"])
            a=len(raw)-3
            c=cmd("f","index","locate",*loc,"--direction","calculate","--address",str(a))
            self.assertEqual((c["coordinate"]["L"],c["coordinate"]["W"]),(193,1))
            rev=cmd("f","index","locate",*loc,"--direction","reverse","--coordinate",json.dumps(c["coordinate"]),"--binding-token",c["binding_token"])
            self.assertEqual(rev["address"],a)
            print("GF_RANGE_JSON="+json.dumps(rg),flush=True)
            print("GF_INDEX_JSON="+json.dumps(r),flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
