import unittest,tempfile,subprocess,sys,os,json,time,hashlib,shutil,concurrent.futures
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GIB=1024**3
@unittest.skipUnless(os.name=='nt','Windows binary stream')
class Stream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='cm-gib-'); cls.base=Path(cls.tmp.name); cls.addClassCleanup(cls.tmp.cleanup)
        if shutil.disk_usage(cls.base).free<8*GIB: raise unittest.SkipTest('Need 8 GiB free for non-sparse fixtures')
        cls.allowed=cls.base/'allowed'; cls.allowed.mkdir(); cls.file=cls.allowed/'dense.bin'; cls.env=dict(os.environ,CM_HOME=str(cls.base/'state'),CM_TRANSPORT='oneshot')
        cls.block=os.urandom(4*1024*1024); cls.tail=os.urandom(64); cls.size=2*GIB+64
        h=hashlib.sha256()
        with cls.file.open('wb') as f:
            for i in range(512): f.write(cls.block); h.update(cls.block)
            f.write(cls.tail); h.update(cls.tail); f.flush(); os.fsync(f.fileno())
        cls.expected=h.hexdigest()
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
        print('FIXTURE_JSON='+json.dumps({'bytes':cls.size,'dense_write':True,'free_bytes':shutil.disk_usage(cls.base).free}),flush=True)
    @classmethod
    def stop(cls):
        if cls.broker.poll() is None:
            try: cls.cmd('runtime','stop'); cls.broker.wait(timeout=15)
            finally:
                if cls.broker.poll() is None: cls.broker.kill(); cls.broker.wait()
    @classmethod
    def cmd(cls,*a,env=None,ok=True):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*a],env=env or cls.env,cwd=ROOT,text=True,capture_output=True,timeout=240)
        out=json.loads(r.stdout); assert (r.returncode==0)==ok,(a,out,r.stderr); return out['result'] if ok else out['code']
    def stream(self,name,*args,ok=True):
        return self.cmd('g','native','stream','--id','dense','--out',str(self.base/name),*args,env=self.pipe,ok=ok)
    def test_01_range_64bit(self):
        r=self.stream('tail.bin','--offset',str(2*GIB),'--length','64'); self.assertEqual((self.base/'tail.bin').read_bytes(),self.tail); self.assertEqual(r['bytes'],64)
    def test_02_full_dense_2gib(self):
        r=self.stream('full.bin'); self.assertEqual(r['bytes'],self.size); self.assertEqual(r['sha256'],self.expected)
        p=self.base/'full.bin'
        with p.open('rb') as f: self.assertEqual(hashlib.file_digest(f,'sha256').hexdigest(),self.expected)
        self.assertIsNotNone(r['worker_peak_rss_bytes']); self.assertLess(r['worker_peak_rss_bytes'],128*1024**2)
        p.unlink(); print('FULL_BENCHMARK_JSON='+json.dumps(r),flush=True)
    def test_02b_handle_full_dense_2gib(self):
        r=self.stream('handle.bin','--data-plane','handle'); self.assertEqual(r['bytes'],self.size); self.assertEqual(r['sha256'],self.expected)
        self.assertEqual(r['data_plane'],'handle'); self.assertLess(r['worker_peak_rss_bytes'],128*1024**2)
        p=self.base/'handle.bin'
        with p.open('rb') as f: self.assertEqual(hashlib.file_digest(f,'sha256').hexdigest(),self.expected)
        p.unlink(); print('HANDLE_BENCHMARK_JSON='+json.dumps(r),flush=True)
    def test_03_two_parallel_gib(self):
        h=hashlib.sha256()
        for i in range(256): h.update(self.block)
        expected=h.hexdigest(); t=time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            futures=[ex.submit(self.stream,'parallel%d.bin'%i,'--offset',str(i*GIB),'--length',str(GIB)) for i in range(2)]
            results=[f.result() for f in futures]
        elapsed=time.perf_counter()-t
        for i,r in enumerate(results):
            self.assertEqual(r['bytes'],GIB); self.assertEqual(r['sha256'],expected); self.assertLess(r['worker_peak_rss_bytes'],128*1024**2)
            p=self.base/('parallel%d.bin'%i)
            with p.open('rb') as f: self.assertEqual(hashlib.file_digest(f,'sha256').hexdigest(),expected)
            p.unlink()
        print('PARALLEL_BENCHMARK_JSON='+json.dumps({'bytes':2*GIB,'elapsed_seconds':elapsed,'throughput_mib_s':2048/elapsed,'workers_peak_rss_bytes':[r['worker_peak_rss_bytes'] for r in results]}),flush=True)
    def test_03b_two_parallel_handles(self):
        h=hashlib.sha256()
        for i in range(256): h.update(self.block)
        expected=h.hexdigest(); t=time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            futures=[ex.submit(self.stream,'handle%d.bin'%i,'--data-plane','handle','--offset',str(i*GIB),'--length',str(GIB)) for i in range(2)]
            results=[f.result() for f in futures]
        elapsed=time.perf_counter()-t
        for i,r in enumerate(results):
            self.assertEqual(r['bytes'],GIB); self.assertEqual(r['sha256'],expected); self.assertLess(r['worker_peak_rss_bytes'],128*1024**2)
            p=self.base/('handle%d.bin'%i)
            with p.open('rb') as f: self.assertEqual(hashlib.file_digest(f,'sha256').hexdigest(),expected)
            p.unlink()
        print('HANDLE_PARALLEL_JSON='+json.dumps({'bytes':2*GIB,'elapsed_seconds':elapsed,'throughput_mib_s':2048/elapsed,'workers_peak_rss_bytes':[r['worker_peak_rss_bytes'] for r in results]}),flush=True)
    def test_04_no_overwrite_and_range_failure(self):
        p=self.base/'existing.bin'; p.write_bytes(b'keep')
        self.assertEqual(self.stream('existing.bin','--length','4',ok=False),'DESTINATION_EXISTS'); self.assertEqual(p.read_bytes(),b'keep')
        self.assertEqual(self.stream('invalid.bin','--offset',str(self.size+1),ok=False),'OUT_OF_BOUNDS'); self.assertFalse((self.base/'invalid.bin').exists())
        self.assertFalse(list(self.base.glob('.cm-stream-*.part')))
    def test_05_revoked(self):
        self.cmd('auth','revoke',env=self.pipe)
        self.assertEqual(self.stream('revoked.bin','--length','4',ok=False),'SESSION_REVOKED'); self.assertFalse((self.base/'revoked.bin').exists()); self.assertEqual(self.stream('revoked-h.bin','--data-plane','handle','--length','4',ok=False),'SESSION_REVOKED'); self.assertFalse((self.base/'revoked-h.bin').exists())
        self.cmd('auth','open',env=self.pipe)
    def test_06_permission_and_source_type(self):
        self.cmd('auth','open','--rwxd','0100',env=self.pipe)
        self.assertEqual(self.stream('no-read.bin','--length','4',ok=False),'ACCESS_DENIED'); self.assertFalse((self.base/'no-read.bin').exists()); self.assertEqual(self.stream('no-read-h.bin','--data-plane','handle','--length','4',ok=False),'ACCESS_DENIED'); self.assertFalse((self.base/'no-read-h.bin').exists())
        self.cmd('auth','open',env=self.pipe)
        self.assertFalse(list(self.base.glob('.cm-stream-*.part')))
if __name__=='__main__': unittest.main(verbosity=2)
