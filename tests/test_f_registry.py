"""Stage 3 registry tests. All state and source fixtures are temporary."""
import json, os, sys, tempfile, subprocess, unittest
from pathlib import Path
from unittest.mock import patch
from plugins.F import persistent as pr
from plugins.F.registry import FError, COORD_TEXT, COORD_FIXED
ROOT=Path(__file__).resolve().parents[1]
FMT="fixture-text@1.0.0"
FIX=dict(id="words@1.0.0",kind="fixed",coordinate_version=COORD_FIXED,row_bytes=128,word_bytes=2)

class Registry(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.env=patch.dict(os.environ,{"CM_HOME":self.tmp.name}); self.env.start(); self.addCleanup(self.env.stop)
    def op(self,op,**p): return pr.operation(op,p,lambda:None)
    def error(self,code,fn,*a,**kw):
        with self.assertRaises(FError) as c: fn(*a,**kw)
        self.assertEqual(c.exception.code,code)
    def bind(self,fmt=FMT,func="utf8@1.0.0",cv=COORD_TEXT):
        return self.op("function.bind",format_ref=fmt,function_id=func,coordinate_version=cv)["binding_token"]
    def test_missing_and_immutable(self):
        self.error("NO_FUNCTION",pr.resolve,FMT)
        self.op("function.declare",spec=FIX)
        self.error("FUNCTION_INVALID",self.op,"function.declare",spec=dict(FIX,word_bytes=4))
    def test_binding_and_generation(self):
        t=self.bind(); self.assertEqual(t,self.bind())
        self.error("FUNCTION_AMBIGUOUS",self.bind,FMT,"utf16le@1.0.0")
        self.op("function.unbind",format_ref=FMT,coordinate_version=COORD_TEXT)
        self.assertNotEqual(t,self.bind())
        self.op("function.declare",spec=FIX)
        self.bind(FMT,"words@1.0.0",COORD_FIXED)
        self.error("FUNCTION_AMBIGUOUS",pr.resolve,FMT)
        self.assertEqual(pr.resolve(FMT,COORD_FIXED)[0].word_bytes,2)
    def test_retire_and_rollback(self):
        self.op("function.declare",spec=FIX); self.bind(FMT,"words@1.0.0",COORD_FIXED)
        self.error("FUNCTION_IN_USE",self.op,"function.remove",function_id=FIX["id"])
        self.op("function.unbind",format_ref=FMT,coordinate_version=COORD_FIXED)
        self.op("function.remove",function_id=FIX["id"])
        self.error("FUNCTION_INVALID",self.op,"function.declare",spec=FIX)
        self.error("ACCESS_DENIED",self.op,"function.remove",function_id="utf8@1.0.0")
        count=0
        def deny():
            nonlocal count
            count+=1
            if count==2: raise FError("ACCESS_DENIED","TEST","deny")
        self.error("ACCESS_DENIED",pr.operation,"function.bind",dict(format_ref=FMT,function_id="utf8@1.0.0",coordinate_version=COORD_TEXT),deny)
        self.error("NO_FUNCTION",pr.resolve,FMT)
    def test_cross_process(self):
        token=self.bind()
        p=subprocess.run([sys.executable,"-c","from plugins.F.persistent import resolve; print(resolve('"+FMT+"')[1])"],cwd=ROOT,text=True,capture_output=True,check=True)
        self.assertEqual(p.stdout.strip(),token)
class CLI(unittest.TestCase):
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as t:
            base=Path(t); root=base/"allowed"; root.mkdir(); source=root/"sample.txt"; source.write_bytes("a😀\r\n中".encode())
            env=dict(os.environ,CM_HOME=str(base/"state"),CM_TRANSPORT="oneshot",PYTHONUTF8="1")
            def cmd(*args,ok=True):
                p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=env,text=True,encoding="utf8",capture_output=True,timeout=120)
                r=json.loads(p.stdout); self.assertEqual(p.returncode==0,ok,(args,r,p.stderr))
                return r["result"] if ok else r["code"]
            cmd("init","--root",str(root))
            cmd("g","space","mount","--id","sample","--source",str(source))
            fmt="builtin-local@1.0.0"; loc=["--id","sample","--format",fmt]
            self.assertEqual(cmd("f","calculate",*loc,"--address","0",ok=False),"NO_FUNCTION")
            bind=["f","function","bind","--format",fmt,"--function","utf8@1.0.0","--coordinate-version",COORD_TEXT]
            first=cmd(*bind)
            r=cmd("f","calculate",*loc,"--address","7")
            self.assertEqual((r["coordinate"]["L"],r["coordinate"]["W"]),(2,1))
            self.assertEqual(r["binding_token"],first["binding_token"])
            reverse=["f","reverse",*loc,"--coordinate",json.dumps(r["coordinate"]),"--binding-token",r["binding_token"]]
            self.assertEqual(cmd(*reverse)["address"],7)
            cmd("auth","open","--rwxd","1000")
            self.assertEqual(cmd("f","function","unbind","--format",fmt,"--coordinate-version",COORD_TEXT,ok=False),"ACCESS_DENIED")
            self.assertEqual(len(cmd("f","binding","list")["bindings"]),1)
            cmd("auth","open")
            cmd("f","function","unbind","--format",fmt,"--coordinate-version",COORD_TEXT)
            self.assertNotEqual(cmd(*bind)["binding_token"],first["binding_token"])
            self.assertEqual(cmd(*reverse,ok=False),"VERSION_MISMATCH")
            self.assertEqual(cmd("f","calculate",*loc,"--template","utf8","--address","0")["coordinate"]["L"],1)
if __name__=="__main__": unittest.main(verbosity=2)
