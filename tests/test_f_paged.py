"""Stage6 tests: incremental decoder, durable segment commits, CLI >1 MiB text."""
import hashlib,json,os,struct,sys,tempfile,unittest,subprocess
from pathlib import Path
from unittest.mock import patch
from plugins.F.scan import Scanner,locate,STEP
from plugins.F.registry import FError,COORD_TEXT
from plugins.F import paged,persistent
from f_limits import INDEX_SEGMENT
ROOT=Path(__file__).resolve().parents[1]
FMT="builtin-local@1.0.0"

class Native(unittest.TestCase):
    def test_restart_scalar_and_crlf(self):
        for kind,enc in (("utf8","utf-8"),("utf16le","utf-16-le"),("utf16be","utf-16-be")):
            text="a"*65535+"😀\r\n中\rZ\n"+"x"*65540
            data=text.encode(enc)
            baseline=Scanner(kind); whole=baseline.feed(data,True)
            scan=Scanner(kind); out=bytearray(); pos=0
            for step in (1,65534,1,1,2,3,4,65535,5):
                end=min(pos+step,len(data));out.extend(scan.feed(data[pos:end]))
                scan=Scanner(kind,scan.save());pos=end
            out.extend(scan.feed(data[pos:],True))
            self.assertEqual(bytes(out),whole); self.assertEqual(scan.save(),baseline.save())
            self.assertEqual(scan.received,len(data))
            pts=list(struct.iter_unpack("<QQQQ",out))
            a=len(("a"*65535+"😀\r\n").encode(enc))
            point=max((x for x in pts if x[0]<=a),key=lambda x:x[0])
            window=data[point[0]:point[0]+STEP+7]
            self.assertEqual(locate(kind,point,window,False,a,0),(2,1))
            self.assertEqual(locate(kind,point,window,True,2,1),(a,0))
    def test_truncated_tail_rejected(self):
        s=Scanner("utf8");s.feed(b"a\xf0\x9f")
        with self.assertRaises(FError) as c: s.feed(b"",True)
        self.assertEqual(c.exception.code,"DECODE_ERROR")
    def test_dense_lines_bounded(self):
        data=b"\n"*(2*1024*1024)
        s=Scanner("utf8");p=s.feed(data,True)
        self.assertEqual(len(p),32*32); self.assertEqual(s.state.l,len(data)+1)
    def test_resume_commit_and_failure(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t}),patch.object(paged,"INDEX_SEGMENT",65536):
            persistent.operation("function.bind",dict(format_ref=FMT,function_id="utf8@1.0.0",coordinate_version=COORD_TEXT),lambda:None)
            data=b"a"*65535+"😀\r\n中".encode()
            g=dict(storage_id="s",resource_id="f",revision="1"*64,size=len(data),format_ref=FMT)
            base=dict(storage_id="s",resource="",format_ref=FMT)
            def invoke(op,**kw):return paged.operation({"payload":dict(base,**kw),"operation":op},"sid",g,lambda:None)
            def stream(r,sid,g,checkpoint,*,offset=None,length=None,on_data=None):
                off,n=(r["payload"]["offset"],r["payload"]["length"]) if offset is None else (offset,length)
                part=data[off:off+n]; on_data(memoryview(part)); checkpoint()
                return {"bytes":n,"sha256":hashlib.sha256(part).hexdigest()}
            with patch.object(paged,"verify",stream):
                first=invoke("index.build",offset=0,length=65536)
                self.assertFalse(first["complete"]); self.assertEqual(first["committed_bytes"],65536)
                with self.assertRaises(FError) as c: invoke("index.build",offset=0,length=65536)
                self.assertEqual(c.exception.code,"INDEX_OFFSET_MISMATCH")
                def interrupted(*a,**kw):
                    stream(*a,**kw); raise FError("STREAM_FAILED","TEST","simulated failure")
                with patch.object(paged,"verify",interrupted):
                    with self.assertRaises(FError): invoke("index.build",offset=65536,length=len(data)-65536)
                self.assertEqual(invoke("index.status")["committed_bytes"],65536)
                end=invoke("index.build",offset=65536,length=len(data)-65536)
                self.assertTrue(end["complete"])
                loc=invoke("index.locate",direction="calculate",address=65541)
                self.assertEqual((loc["coordinate"]["L"],loc["coordinate"]["W"]),(2,1))
                rev=invoke("index.locate",direction="reverse",coordinate=loc["coordinate"],binding_token=loc["binding_token"])
                self.assertEqual(rev["address"],65541)
                persistent.operation("function.unbind",dict(format_ref=FMT,coordinate_version=COORD_TEXT),lambda:None)
                persistent.operation("function.bind",dict(format_ref=FMT,function_id="utf8@1.0.0",coordinate_version=COORD_TEXT),lambda:None)
                self.assertFalse(invoke("index.status")["complete"])

class CLI(unittest.TestCase):
    def test_large_text_paged_e2e(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/"allowed";root.mkdir()
            src=root/"text.txt"; data=b"a"*(2*1024*1024-1)+"😀\r\n中".encode();src.write_bytes(data)
            env=dict(os.environ,CM_HOME=str(Path(t)/"state"),CM_TRANSPORT="oneshot",PYTHONUTF8="1")
            def cmd(*args,ok=True):
                p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=env,text=True,encoding="utf8",capture_output=True,timeout=125)
                r=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,r,p.stderr));return r["result"] if ok else r["code"]
            cmd("init","--root",str(root));cmd("g","space","mount","--id","big","--source",str(src))
            cmd("f","function","bind","--format",FMT,"--function","utf8@1.0.0","--coordinate-version",COORD_TEXT)
            loc=["--id","big","--format",FMT]
            st=cmd("f","index","status",*loc);self.assertFalse(st["complete"])
            r=cmd("f","index","build",*loc,"--offset","0","--length",str(len(data)))
            self.assertTrue(r["complete"]);self.assertEqual(r["committed_bytes"],len(data))
            self.assertEqual(cmd("f","index","status",*loc)["index_id"],r["index_id"])
            address=len(data)-3
            c=cmd("f","index","locate",*loc,"--direction","calculate","--address",str(address))
            self.assertEqual((c["coordinate"]["L"],c["coordinate"]["W"]),(2,1))
            self.assertEqual(cmd("f","index","locate",*loc,"--direction","reverse","--coordinate",json.dumps(c["coordinate"]),"--binding-token",c["binding_token"])["address"],address)
            src.write_bytes(data+b"x")
            self.assertFalse(cmd("f","index","status",*loc)["complete"])
            self.assertEqual(cmd("f","index","locate",*loc,"--direction","calculate","--address","0",ok=False),"INDEX_INCOMPLETE")
            print("PAGED_BUILD_JSON="+json.dumps(r),flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
