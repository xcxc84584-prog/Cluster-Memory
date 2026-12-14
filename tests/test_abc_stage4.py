"""FG fixture unit/integration tests. No production CM_HOME or live routes."""
import hashlib,json,os,random,subprocess,sys,tempfile,threading,unittest
from concurrent.futures import ThreadPoolExecutor
from common import Fault
from linker.managed_wire import digest
from plugins.F.managed_task import execute as f_task
from plugins.G.managed_store import Store
from plugins.G.managed_task import execute as g_task
def sha(data):return hashlib.sha256(data).hexdigest()
def ext(origin,blob,n,off=0,bo=0):
    return dict(origin=origin,origin_offset=off,length=n,blob=blob,blob_offset=bo)
def base(op,v,es,parent=None,i=0,valid=True):
    return dict(S="S1",F="F1",V=sha(v.encode()),I=i,P=0,valid=valid,binding_token="binary/fixture",
                parentV=parent,operation_id=op,policy_root=sha(b"fixture"),extents=es)
def prep(m):return f_task({"manifest":m})["manifest"]
def cas(m):return {k:m[k] for k in ("V","I","P")}

class ABCStage4(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.s=Store(self.tmp.name)
    def fault(self,code,fn,*args):
        with self.assertRaises(Fault) as e:fn(*args)
        self.assertEqual(e.exception.code,code)
    def blob(self,b):
        h=sha(b);self.s.stage(b,h);return h
    def initial(self):
        h=self.blob(b"ABCDEFGH");m=prep(base("op0","v0",[ext(1,h,8)]))
        self.s.commit(m,None);return m
    def change(self,m,op="op1",v="v1"):
        h=m["extents"][0]["blob"];new=self.blob(b"xy")
        return prep(base(op,v,[ext(1,h,3),ext(2,new,2),ext(1,h,3,5,5)],m["V"],m["I"]+1))
    def test_stage_and_seal(self):
        self.fault("HASH_MISMATCH",self.s.stage,b"x",sha(b"y"))
        h=self.blob(b"abc");self.assertTrue(self.s.stage(b"abc",h)["sealed"])
        self.assertIsNone(self.s.inspect("S1","F1"))
        self.assertEqual(self.s.status("not-committed"),{"status":"UNKNOWN"})
    def test_manifest_layout(self):
        h=self.blob(b"abc")
        m=prep(base("a","v",[ext(1,h,2),ext(2,h,1,0,2)]))
        self.assertEqual(m["size"],3)
        self.assertEqual(m["index_root"],digest([0,2]))
        self.assertEqual(m["origin_root"],digest([(1,0,2,0),(2,0,1,2)]))
        self.fault("INVALID_REQUEST",prep,base("a","v",[ext(1,h,2),ext(1,h,2,1,1)]))
    def test_immutable_history(self):
        m=self.initial();new=self.change(m)
        self.s.commit(new,cas(m));self.assertEqual(self.s.read("S1","F1",m["V"],0,8),b"ABCDEFGH")
        self.assertEqual(self.s.read("S1","F1",new["V"],0,8),b"ABCxyFGH")
        self.assertEqual(self.s.read("S1","F1",new["V"],2,4),b"CxyF")
        self.assertEqual(self.s.inspect("S1","F1")["V"],new["V"])
    def test_idempotence_conflict(self):
        m=self.initial();new=self.change(m)
        self.s.commit(new,cas(m))
        self.assertTrue(self.s.commit(new,cas(m))["replayed"])
        alt=self.change(m,"op1","different")
        self.fault("OPERATION_CONFLICT",self.s.commit,alt,cas(m))
        self.fault("VERSION_CONFLICT",self.s.commit,self.change(m,"op2","different"),cas(m))
    def test_missing_blob_and_tamper(self):
        m=self.initial()
        bad=prep(base("bad","v2",[ext(2,sha(b"missing"),1)],m["V"],1))
        self.fault("BLOB_MISSING",self.s.commit,bad,cas(m))
        bad=prep(base("bad","v2",[ext(2,m["extents"][0]["blob"],9)],m["V"],1))
        self.fault("OUT_OF_BOUNDS",self.s.commit,bad,cas(m))
        bad=self.change(m);bad["I"]=7
        self.fault("HASH_MISMATCH",self.s.commit,bad,cas(m))
        self.assertEqual(self.s.inspect("S1","F1")["V"],m["V"])
    def test_delete(self):
        m=self.initial();new=prep(base("del","deleted",[],m["V"],1,False))
        self.s.commit(new,cas(m))
        self.fault("RESOURCE_INVALID",self.s.read,"S1","F1",new["V"],0,0)
        self.assertEqual(self.s.read("S1","F1",m["V"],0,8),b"ABCDEFGH")
        self.fault("VERSION_CONFLICT",self.s.commit,prep(base("revive","v3",[],new["V"],2)),cas(new))
    def test_policy_cas(self):
        m=self.initial();new=self.change(m);expect=cas(m);expect["P"]=1
        self.fault("VERSION_CONFLICT",self.s.commit,new,expect)
        p=base("op1","v1",new["extents"],m["V"],1);p["P"]=1
        self.fault("VERSION_CONFLICT",self.s.commit,prep(p),cas(m))
    def test_parallel_cas(self):
        m=self.initial();a=self.change(m,"a","va");b=self.change(m,"b","vb")
        barrier=threading.Barrier(2)
        def writer(x):
            barrier.wait()
            try:self.s.commit(x,cas(m));return "COMMITTED"
            except Fault as e:return e.code
        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(list(pool.map(writer,[a,b])),["COMMITTED","VERSION_CONFLICT"])
    def crash(self,m,expected,phase):
        script="""import json,os,sys
from plugins.G.managed_store import Store
p=json.load(sys.stdin)
def hook(phase):
    if phase==p['phase']:os._exit(77)
Store(p['root']).commit(p['m'],p['expected'],hook)
"""
        r=subprocess.run([sys.executable,"-c",script],input=json.dumps(dict(root=self.tmp.name,m=m,expected=expected,phase=phase)),text=True,capture_output=True,timeout=30)
        self.assertEqual(r.returncode,77,r.stderr)
    def test_real_crash_before(self):
        m=self.initial();new=self.change(m);self.crash(new,cas(m),"before_commit")
        reopened=Store(self.tmp.name)
        self.assertEqual(reopened.inspect("S1","F1")["V"],m["V"])
        self.assertEqual(reopened.status("op1")["status"],"UNKNOWN")
        self.assertFalse(reopened.commit(new,cas(m))["replayed"])
    def test_real_crash_after(self):
        m=self.initial();new=self.change(m);self.crash(new,cas(m),"after_commit")
        reopened=Store(self.tmp.name)
        self.assertEqual(reopened.inspect("S1","F1")["V"],new["V"])
        self.assertEqual(reopened.status("op1")["status"],"COMMITTED")
        self.assertTrue(reopened.commit(new,cas(m))["replayed"])
    def test_corruption_detected(self):
        m=self.initial();h=m["extents"][0]["blob"]
        with self.s.tx() as c:c.execute("UPDATE blob SET data=? WHERE id=?",(b"corrupt!",h))
        self.fault("HASH_MISMATCH",self.s.read,"S1","F1",m["V"],0,8)
    def test_task_envelope(self):
        h=sha(b"abc")
        g_task(self.s,dict(operation="stage",payload=dict(data=b"abc",expected=h)))
        m=prep(base("op0","v0",[ext(1,h,3)]))
        out=g_task(self.s,dict(operation="commit",payload=dict(m=m,expected=None)))
        self.assertEqual(out["result"]["status"],"COMMITTED")
        self.assertEqual(out["diagnostic"]["audit"],"NOT_CONNECTED")
if __name__=="__main__":unittest.main()
