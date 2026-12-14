"""Stage7: deterministic native parallel grid, strict boundaries, legacy migration."""
import hashlib,json,os,random,struct,tempfile,time,unittest
from unittest.mock import patch
from plugins.F.scan import GridScanner,Scanner,locate,STEP
from plugins.F.registry import FError,COORD_TEXT
from plugins.F import paged,persistent
from f_limits import CHUNK_MAX
FMT="builtin-local@1.0.0"

class Parallel(unittest.TestCase):
    def test_grid_parallel_oracle(self):
        for kind,enc in (("utf8","utf-8"),("utf16le","utf-16-le"),("utf16be","utf-16-be")):
            # Repeated lines plus long lines and scalars around absolute grid boundaries.
            unit="a"*(65535 if kind=="utf8" else 32767)+"😀\r\n中\rZ\n"
            text=unit*(36 if kind=="utf8" else 36)
            raw=text.encode(enc)
            self.assertLess(len(raw),CHUNK_MAX)
            seq=GridScanner(kind,workers=1); ref=seq.feed(raw,True)
            timings={}
            for workers in (2,4,8):
                sc=GridScanner(kind,workers=workers)
                result=sc.feed(raw,True)
                self.assertEqual(result,ref)
                self.assertEqual(sc.save(),seq.save())
                self.assertGreaterEqual(sc.max_workers_used,2)
                timings[str(workers)]=dict(ns=sc.native_scan_ns,actual=sc.max_workers_used)
            # Restore continuation after each non-aligned input chunk.
            sc=GridScanner(kind,workers=8); out=bytearray();pos=0
            for length in (1,65534,1,3,513777,700001,819201):
                end=min(pos+length,len(raw));out.extend(sc.feed(raw[pos:end]))
                sc=GridScanner(kind,sc.save(),workers=4);pos=end
            out.extend(sc.feed(raw[pos:],True))
            self.assertEqual(bytes(out),ref);self.assertEqual(sc.save(),seq.save())
            # Independently calculate positions for each unit using Python encoding.
            pts=list(struct.iter_unpack("<QQQQ",ref)); by=[x[0] for x in pts]
            import bisect
            unit_bytes=len(unit.encode(enc)); c0=len(unit.split("😀")[0].encode(enc))
            middle=len(("😀\r\n").encode(enc))
            for j in (0,1,8,19,35):
                for address,l,w in ((j*unit_bytes,j*3+1,1),
                    (j*unit_bytes+c0,j*3+1,len(unit.split("😀")[0])+1),
                    (j*unit_bytes+c0+middle,j*3+2,1)):
                    i=bisect.bisect_right(by,address)-1;point=pts[i]
                    end=by[i+1] if i+1<len(by) else len(raw)
                    window=raw[point[0]:end]
                    self.assertEqual(locate(kind,point,window,False,address,0),(l,w))
                    self.assertEqual(locate(kind,point,window,True,l,w),(address,0))
            self.assertTrue(all(0<=p-i*STEP<=3 for i,p in enumerate(by)))
            print("PARALLEL_JSON="+json.dumps(dict(kind=kind,bytes=len(raw),points=len(pts),serial_ns=seq.native_scan_ns,parallel=timings)),flush=True)
    def test_crlf_worker_cut(self):
        # Internal 1 MiB cut begins with LF, preceding part ends CR.
        raw=b"a"*((1<<20)-1)+b"\r\n"+b"x"*((1<<20)-1)
        one=GridScanner("utf8",workers=1);ref=one.feed(raw,True)
        two=GridScanner("utf8",workers=2);out=two.feed(raw,True)
        self.assertEqual(out,ref);self.assertEqual(two.save(),one.save())
        self.assertEqual(two.state.l,2);self.assertEqual(two.state.w,1<<20)
    def test_bad_boundary_and_atomic_state(self):
        for kind,raw in (("utf8",b"a"*((1<<20)-1)+b"\xf0\x80"+b"x"*(1<<20)),
                         ("utf16le",b"a\0"*((1<<19)-1)+b"\x00\xd8"+b"a\0"*(1<<19))):
            sc=GridScanner(kind,workers=2);before=sc.save()
            with self.assertRaises(FError) as c:sc.feed(raw,True)
            self.assertEqual(c.exception.code,"DECODE_ERROR");self.assertEqual(sc.save(),before)
    def test_config_limits(self):
        for v in ("0","9","-1","999999","abc"):
            with patch.dict(os.environ,{"CM_F_SCAN_WORKERS":v}):
                with self.assertRaises(FError):GridScanner("utf8")

class Compatibility(unittest.TestCase):
    def test_legacy_read_and_resume(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t}),patch.object(paged,"INDEX_SEGMENT",STEP):
            persistent.operation("function.bind",dict(format_ref=FMT,function_id="utf8@1.0.0",coordinate_version=COORD_TEXT),lambda:None)
            raw=b"a"*(STEP-1)+"😀\r\n中".encode()
            g=dict(storage_id="s",resource_id="f",revision="1"*64,size=len(raw),format_ref=FMT)
            base=dict(storage_id="s",resource="",format_ref=FMT)
            f,token,key,identity=paged.binding(g,base,1)
            sc=Scanner("utf8");blob=sc.feed(raw[:STEP])
            first=paged.RECORD.unpack_from(blob)
            with paged.db() as c:
                c.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?)",(key,identity,len(raw),STEP,json.dumps(sc.save()),0,len(blob)//32,len(blob)))
                c.execute("INSERT INTO segments VALUES(?,?,?,?,?,?,?,?,?)",(key,0,STEP,*first[:3],blob,hashlib.sha256(blob).hexdigest(),hashlib.sha256(raw[:STEP]).hexdigest()))
                c.commit()
            def invoke(op,**kw):return paged.operation({"payload":dict(base,**kw),"operation":op},"sid",g,lambda:None)
            def stream(r,sid,g,checkpoint,*,offset=None,length=None,on_data=None):
                off,n=(r["payload"]["offset"],r["payload"]["length"]) if offset is None else (offset,length)
                part=raw[off:off+n];on_data(memoryview(part));checkpoint()
                return {"bytes":n,"sha256":hashlib.sha256(part).hexdigest()}
            with patch.object(paged,"verify",stream):
                st=invoke("index.status");self.assertEqual(st["index_schema"],1)
                self.assertEqual(st["next_offset"],STEP)
                r=invoke("index.build",offset=STEP,length=len(raw)-STEP);self.assertEqual(r["index_schema"],1);self.assertTrue(r["complete"])
                c=invoke("index.locate",direction="calculate",address=len(raw)-3)
                self.assertEqual((c["coordinate"]["L"],c["coordinate"]["W"]),(2,1))
                self.assertEqual(invoke("index.locate",direction="reverse",coordinate=c["coordinate"],binding_token=token)["address"],len(raw)-3)
                with self.assertRaises(FError) as e:invoke("index.locate",direction="reverse",coordinate=dict(c["coordinate"],W=9999),binding_token=token)
                self.assertEqual(e.exception.code,"COORDINATE_OUT_OF_RANGE")
if __name__=="__main__":unittest.main(verbosity=2)
