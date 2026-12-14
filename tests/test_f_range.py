"""Stage five: 1 TiB logical sparse fixture, actual 256 MiB and 1 GiB transfers.
Never allocate 1 TiB physical data. All files/state isolated in temporary folders.
"""
import ctypes as C, ctypes.wintypes as W, hashlib,json,os,sys,subprocess,tempfile,unittest,shutil
from pathlib import Path
from f_limits import *
from common import request
from security_wire import mac
ROOT=Path(__file__).resolve().parents[1]

class Geometry(unittest.TestCase):
    def test_1tib_segments(self):
        self.assertEqual(len(list(segments(SOURCE_MAX))),1024)
        self.assertEqual(list(segments(SOURCE_MAX))[-1],(SOURCE_MAX-SEGMENT_MAX,SEGMENT_MAX))
        self.assertTrue(valid_range(SOURCE_MAX,0))
        for a,b in ((-1,1),(True,1),(0,SEGMENT_MAX+1),(SOURCE_MAX,1),(SOURCE_MAX-1,2)):
            self.assertFalse(valid_range(a,b))
        self.assertEqual(list(segments(SEGMENT_MAX+1))[-1],(SEGMENT_MAX,1))

def sparse_file(path):
    import msvcrt
    api=C.windll.kernel32.DeviceIoControl
    api.argtypes=[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]
    api.restype=W.BOOL
    with path.open("w+b",buffering=0) as f:
        count=W.DWORD()
        if not api(msvcrt.get_osfhandle(f.fileno()),0x900C4,None,0,None,0,C.byref(count),None):
            raise unittest.SkipTest("Filesystem does not support sparse fixtures")
        f.seek(SOURCE_MAX-4); f.write(b"TAIL")
    assert path.stat().st_size==SOURCE_MAX

@unittest.skipUnless(os.name=="nt","Windows range stream")
class Range(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        cls.base=Path(cls.tmp.name); cls.root=cls.base/"allowed"; cls.root.mkdir()
        cls.env=dict(os.environ,CM_HOME=str(cls.base/"state"),CM_TRANSPORT="oneshot",PYTHONUTF8="1")
        cls.src=cls.root/"source.bin"; cls.src.write_bytes(b"abcdef")
        cls.cmd("init","--root",str(cls.root))
        cls.cmd("g","space","mount","--id","sample","--source",str(cls.src))
    @classmethod
    def cmd(cls,*args,ok=True):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=cls.env,text=True,encoding="utf8",capture_output=True,timeout=125)
        r=json.loads(p.stdout)
        if (p.returncode==0)!=ok: raise AssertionError((args,r,p.stderr))
        return r["result"] if ok else r["code"]
    def verify(self,mount,off,n,ok=True):
        return self.cmd("f","range-verify","--id",mount,"--format","builtin-local@1.0.0",
                        "--offset",str(off),"--length",str(n),ok=ok)
    def test_01_small_and_bounds(self):
        r=self.verify("sample",1,3); self.assertTrue(r["verified"]); self.assertEqual(r["sha256"],hashlib.sha256(b"bcd").hexdigest())
        self.assertEqual(self.verify("sample",6,0)["bytes"],0)
        self.assertEqual(self.verify("sample",5,2,False),"OUT_OF_BOUNDS")
        self.assertEqual(self.verify("sample",0,SEGMENT_MAX+1,False),"OUT_OF_BOUNDS")
    def test_02_256mib_physical(self):
        if shutil.disk_usage(self.root).free<512*1024**2: self.skipTest("Insufficient free disk space")
        f=self.root/"physical.bin"; block=bytes(range(256))*(CHUNK_MAX//256); h=hashlib.sha256()
        with f.open("wb",buffering=0) as out:
            for i in range(SEGMENT_TARGET_MIN//len(block)):
                out.write(block); h.update(block)
            os.fsync(out.fileno())
        self.cmd("g","space","mount","--id","physical","--source",str(f))
        r=self.verify("physical",0,SEGMENT_TARGET_MIN)
        self.assertEqual((r["bytes"],r["sha256"]),(SEGMENT_TARGET_MIN,h.hexdigest()))
        print("PHYSICAL_256_JSON="+json.dumps(r),flush=True)
    def test_03_1tib_sparse_1gib_range(self):
        f=self.root/"logical.bin"; sparse_file(f)
        self.cmd("g","space","mount","--id","logical","--source",str(f))
        c=self.cmd("f","calculate","--id","logical","--format","builtin-local@1.0.0",
                   "--template","fixed","--row-bytes","128","--word-bytes","2","--address",str(SOURCE_MAX-2))
        self.assertEqual((c["coordinate"]["L"],c["coordinate"]["W"]),(SOURCE_MAX//128,64))
        h=hashlib.sha256(); block=bytes(CHUNK_MAX)
        for i in range(SEGMENT_MAX//CHUNK_MAX-1): h.update(block)
        h.update(block[:-4]); h.update(b"TAIL")
        r=self.verify("logical",SOURCE_MAX-SEGMENT_MAX,SEGMENT_MAX)
        self.assertEqual((r["size"],r["bytes"],r["sha256"]),(SOURCE_MAX,SEGMENT_MAX,h.hexdigest()))
        print("SPARSE_1TIB_1GIB_JSON="+json.dumps(r),flush=True)
    def test_04_direct_stream_denied(self):
        s=json.loads((self.base/"state"/"client"/"session.json").read_text())
        r=request("G",OP,dict(storage_id="sample",resource="",format_ref="builtin-local@1.0.0",expected_revision="0"*64,offset=0,length=1,data_plane="handle"))
        sid=s["session_id"]; r["auth"]={"session_id":sid,"tag":mac(s["secret"],{"session_id":sid,"request":r})}
        p=subprocess.run([sys.executable,"-m","linker"],cwd=ROOT,env=self.env,input=json.dumps(r),text=True,encoding="utf8",capture_output=True,timeout=60)
        self.assertEqual(json.loads(p.stdout)["code"],"ACCESS_DENIED")

if __name__=="__main__": unittest.main(verbosity=2)
