import unittest,tempfile,subprocess,sys,os,json,time,hashlib,shutil,concurrent.futures
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
GIB=1024**3
@unittest.skipUnless(os.name=='nt','Windows native engine')
class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='cm-native-'); cls.base=Path(cls.tmp.name); cls.addClassCleanup(cls.tmp.cleanup)
        if shutil.disk_usage(cls.base).free<12*GIB: raise unittest.SkipTest('12 GiB disk space required')
        cls.allowed=cls.base/'allowed'; cls.allowed.mkdir(); cls.file=cls.allowed/'dense.bin'; cls.env=dict(os.environ,CM_HOME=str(cls.base/'state'),CM_TRANSPORT='oneshot')
        cls.block=os.urandom(4*1024*1024); cls.tail=os.urandom(64); cls.size=4*GIB+64; h=hashlib.sha256()
        with cls.file.open('wb') as f:
            for i in range(1024): f.write(cls.block); h.update(cls.block)
            f.write(cls.tail); h.update(cls.tail); f.flush(); os.fsync(f.fileno())
        cls.full_hash=h.hexdigest()
        cls.cmd('init','--root',str(cls.allowed),'--diagnostic-read')
        cls.cmd('g','space','mount','--id','dense','--source',str(cls.file))
        cls.broker=subprocess.Popen([sys.executable,str(ROOT/'cm.py'),'runtime','serve'],env=cls.env,cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.stop)
        for i in range(40):
            try:
                if cls.cmd('runtime','status')['state']=='running': break
            except Exception: time.sleep(.15)
        else: raise RuntimeError('Broker not ready')
        cls.pipe=dict(cls.env,CM_TRANSPORT='pipe')
        print('FIXTURE_JSON='+json.dumps({'bytes':cls.size,'dense_write':True}),flush=True)
    @classmethod
    def stop(cls):
        if cls.broker.poll() is None:
            try: cls.cmd('runtime','stop'); cls.broker.wait(timeout=15)
            finally:
                if cls.broker.poll() is None: cls.broker.kill(); cls.broker.wait()
    @classmethod
    def cmd(cls,*a,env=None,ok=True):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*a],env=env or cls.env,cwd=ROOT,text=True,capture_output=True,timeout=300)
        out=json.loads(r.stdout); assert (r.returncode==0)==ok,(a,out,r.stderr); return out['result'] if ok else out['code']
    def stream(self,name,*args,engine='cpp20',ok=True):
        return self.cmd('g','native','stream','--id','dense','--out',str(self.base/name),'--data-plane','handle','--engine',engine,*args,env=self.pipe,ok=ok)
    def check(self,name,r,n,h):
        self.assertEqual(r['bytes'],n); self.assertEqual(r['sha256'],h); self.assertLess(r['worker_peak_rss_bytes'],128*1024**2)
        with (self.base/name).open('rb') as f: self.assertEqual(hashlib.file_digest(f,'sha256').hexdigest(),h)
        (self.base/name).unlink()
    def digest(self,n):
        h=hashlib.sha256()
        for i in range(n//len(self.block)): h.update(self.block)
        return h.hexdigest()
    def test_01_offset_empty(self):
        r=self.stream('tail.bin','--offset',str(4*GIB),'--length','64'); self.assertEqual(r['engine'],'cpp20'); self.check('tail.bin',r,64,hashlib.sha256(self.tail).hexdigest())
        r=self.stream('empty.bin','--offset',str(self.size),'--length','0'); self.check('empty.bin',r,0,hashlib.sha256(b'').hexdigest())
    def test_02_comparison(self):
        h=self.digest(2*GIB)
        for engine in ('python','cpp20'):
            name=engine+'.bin'; r=self.stream(name,'--length',str(2*GIB),engine=engine); self.assertEqual(r['engine'],engine); self.check(name,r,2*GIB,h)
            print('COMPARE_'+engine.upper()+'_JSON='+json.dumps(r),flush=True)
    def test_03_full_4gib(self):
        r=self.stream('full.bin'); self.check('full.bin',r,self.size,self.full_hash)
        print('FULL_NATIVE_JSON='+json.dumps(r),flush=True)
    def test_04_two_parallel(self):
        h=self.digest(GIB); t=time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            fs=[ex.submit(self.stream,'parallel%d.bin'%i,'--offset',str(i*GIB),'--length',str(GIB)) for i in range(2)]
            results=[f.result() for f in fs]
        dt=time.perf_counter()-t
        for i,r in enumerate(results): self.check('parallel%d.bin'%i,r,GIB,h)
        print('NATIVE_PARALLEL_JSON='+json.dumps({'bytes':2*GIB,'elapsed_seconds':dt,'throughput_mib_s':2048/dt,'workers_peak_rss_bytes':[r['worker_peak_rss_bytes'] for r in results]}),flush=True)
    def test_05_callback_denial(self):
        from plugins.G.native_bridge import copy_native
        from common import Fault
        p=self.base/'callback.bin'; seen=[]
        def deny(n): seen.append(n); raise Fault('SESSION_REVOKED','Test denial')
        with self.file.open('rb',buffering=0) as src,p.open('w+b',buffering=0) as dst:
            with self.assertRaises(Fault) as exc: copy_native(src,dst,0,32*1024**2,4*1024**2,4*1024**2,60,deny)
            self.assertEqual(exc.exception.code,'SESSION_REVOKED')
        self.assertEqual(seen,[4*1024**2]); self.assertEqual(p.stat().st_size,4*1024**2); p.unlink()
    def test_06_authorization_and_bounds(self):
        self.assertEqual(self.stream('invalid.bin','--offset',str(self.size+1),ok=False),'OUT_OF_BOUNDS')
        p=self.base/'exists.bin'; p.write_bytes(b'keep')
        self.assertEqual(self.stream('exists.bin','--length','4',ok=False),'DESTINATION_EXISTS'); self.assertEqual(p.read_bytes(),b'keep')
        self.cmd('auth','open','--rwxd','0100',env=self.pipe)
        self.assertEqual(self.stream('denied.bin','--length','4',ok=False),'ACCESS_DENIED')
        self.cmd('auth','revoke',env=self.pipe)
        self.assertEqual(self.stream('revoked.bin','--length','4',ok=False),'SESSION_REVOKED')
        self.cmd('auth','open',env=self.pipe)
        self.assertFalse((self.base/'denied.bin').exists()); self.assertFalse((self.base/'revoked.bin').exists()); self.assertFalse(list(self.base.glob('.cm-stream-*.part')))
if __name__=='__main__': unittest.main(verbosity=2)
