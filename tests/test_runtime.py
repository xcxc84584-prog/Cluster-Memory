import unittest,tempfile,subprocess,sys,os,json,time,statistics,base64,sqlite3
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
@unittest.skipUnless(os.name=='nt','Windows named pipe only')
class Runtime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.base=Path(cls.tmp.name); cls.allowed=cls.base/'allowed'; cls.allowed.mkdir(); cls.file=cls.allowed/'sample.txt'; cls.file.write_bytes(b'cluster-runtime')
        cls.env=dict(os.environ,CM_HOME=str(cls.base/'state'),CM_TRANSPORT='oneshot')
        cls.cmd('init','--root',str(cls.allowed),'--diagnostic-read')
        cls.broker=subprocess.Popen([sys.executable,str(ROOT/'cm.py'),'runtime','serve'],env=cls.env,cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.clean)
        for i in range(40):
            try:
                if cls.cmd('runtime','status')['state']=='running': break
            except Exception: time.sleep(.15)
        else: raise RuntimeError('broker not ready')
        cls.pipe=dict(cls.env,CM_TRANSPORT='pipe')
    @classmethod
    def clean(cls):
        try:
            if cls.broker.poll() is None: cls.cmd('runtime','stop'); cls.broker.wait(timeout=15)
        finally:
            if cls.broker.poll() is None: cls.broker.kill(); cls.broker.wait()
            cls.tmp.cleanup()
    @classmethod
    def cmd(cls,*a,env=None,ok=True):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*a],env=env or cls.env,cwd=ROOT,text=True,capture_output=True,timeout=45)
        out=json.loads(r.stdout); assert (r.returncode==0)==ok,(a,out,r.stderr); return out['result'] if ok else out['code']
    def test_01_reuse_and_latency(self):
        self.cmd('g','format','list',env=self.pipe)
        a=self.cmd('runtime','status')['workers']
        med={}
        for name,env in [('oneshot',self.env),('pipe',self.pipe)]:
            durations=[]
            for _ in range(5):
                t=time.perf_counter(); self.cmd('g','format','list',env=env); durations.append((time.perf_counter()-t)*1000)
            med[name]=round(statistics.median(durations),2)
        b=self.cmd('runtime','status')['workers']
        for name in ('G','MainCore'):
            self.assertEqual(a[name]['pid'],b[name]['pid']); self.assertEqual(b[name]['starts'],1); self.assertGreater(b[name]['calls'],a[name]['calls'])
        self.assertNotEqual(b['G']['pid'],b['MainCore']['pid'])
        print('BENCHMARK_JSON='+json.dumps(med),flush=True)
    def test_02_mount_and_deferred(self):
        self.cmd('g','space','mount','--id','demo','--source',str(self.file),env=self.pipe)
        r=self.cmd('g','native','read','--id','demo','--length','32',env=self.pipe)
        self.assertEqual(base64.b64decode(r['data']),b'cluster-runtime')
        self.cmd('g','native','read','--id','demo','--delivery','GT','--delivery-id','one',env=self.pipe)
        r=self.cmd('g','dfcs','poll','--mode','GT',env=self.pipe); self.assertEqual(r['deliveries'][0]['delivery_id'],'one')
        self.cmd('g','dfcs','ack','--delivery-id','one',env=self.pipe)
    def test_03_security_and_fallback(self):
        self.cmd('auth','revoke',env=self.pipe)
        self.assertEqual(self.cmd('g','format','list',env=self.pipe,ok=False),'SESSION_REVOKED')
        self.cmd('auth','open','--rwxd','1000',env=self.pipe)
        self.assertEqual(self.cmd('g','space','mount','--id','no','--source',str(self.file),env=self.pipe,ok=False),'ACCESS_DENIED')
        self.cmd('auth','open',env=self.pipe)
        self.assertTrue(self.cmd('g','format','list',env=self.env)['formats'])
    def test_03b_duplicate_broker(self):
        self.assertEqual(self.cmd('runtime','serve',ok=False),'RUNTIME_RUNNING')
        self.assertEqual(self.cmd('runtime','status')['state'],'running')
    def test_03c_stop_busy(self):
        db=sqlite3.connect(self.base/'state'/'g_registry.db')
        proc=None
        try:
            db.execute('BEGIN IMMEDIATE')
            proc=subprocess.Popen([sys.executable,str(ROOT/'cm.py'),'g','space','list'],env=self.pipe,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            for _ in range(15):
                if self.cmd('runtime','status')['inflight']>0: break
                time.sleep(.05)
            else: self.fail('Expected in-flight operation')
            self.assertEqual(self.cmd('runtime','stop',ok=False),'RUNTIME_BUSY')
        finally:
            db.rollback(); db.close()
            if proc is not None:
                try:
                    out,err=proc.communicate(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.communicate(); raise
        self.assertEqual(proc.returncode,0,(out,err))
    def test_04_stop_no_replay(self):
        self.cmd('runtime','stop'); self.broker.wait(timeout=15)
        self.assertEqual(self.broker.returncode,0)
        self.assertEqual(self.cmd('g','format','list',env=self.pipe,ok=False),'RUNTIME_UNAVAILABLE')
        self.assertTrue(self.cmd('g','format','list',env=self.env)['formats'])
if __name__=='__main__': unittest.main(verbosity=2)
