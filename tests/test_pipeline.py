import unittest,tempfile,subprocess,sys,os,json,time,hashlib,shutil,concurrent.futures,struct,msvcrt
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
GIB=1024**3; CHUNK=4*1024**2
@unittest.skipUnless(os.name=='nt','Windows native pipeline')
class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='cm-pipeline-'); cls.base=Path(cls.tmp.name); cls.addClassCleanup(cls.tmp.cleanup)
        if shutil.disk_usage(cls.base).free<8*GIB: raise unittest.SkipTest('8 GiB free required')
        cls.allowed=cls.base/'allowed';cls.allowed.mkdir();cls.file=cls.allowed/'ordered.bin'
        cls.env=dict(os.environ,CM_HOME=str(cls.base/'state'),CM_TRANSPORT='oneshot')
        cls.block=os.urandom(CHUNK-8);cls.tail=os.urandom(64);cls.hashes=[];full=hashlib.sha256()
        with cls.file.open('wb') as f:
            for group in range(2):
                h=hashlib.sha256()
                for i in range(group*256,(group+1)*256):
                    b=struct.pack('<Q',i)+cls.block;f.write(b);h.update(b);full.update(b)
                cls.hashes.append(h.hexdigest())
            cls.full_hash=full.hexdigest();f.write(cls.tail);f.flush();os.fsync(f.fileno())
        cls.cmd('init','--root',str(cls.allowed),'--diagnostic-read')
        cls.cmd('g','space','mount','--id','source','--source',str(cls.file))
        cls.broker=subprocess.Popen([sys.executable,str(ROOT/'cm.py'),'runtime','serve'],env=cls.env,cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.stop)
        for _ in range(40):
            try:
                if cls.cmd('runtime','status')['state']=='running':break
            except Exception:time.sleep(.15)
        else:raise RuntimeError('Broker not ready')
        cls.pipe=dict(cls.env,CM_TRANSPORT='pipe')
        print('FIXTURE_JSON='+json.dumps({'bytes':2*GIB+64,'unique_block_indices':True}),flush=True)
    @classmethod
    def stop(cls):
        if cls.broker.poll() is None:
            try:cls.cmd('runtime','stop');cls.broker.wait(timeout=15)
            finally:
                if cls.broker.poll() is None:cls.broker.kill();cls.broker.wait()
    @classmethod
    def cmd(cls,*a,env=None,ok=True):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*a],env=env or cls.env,cwd=ROOT,text=True,capture_output=True,timeout=300)
        out=json.loads(r.stdout);assert (r.returncode==0)==ok,(a,out,r.stderr);return out['result'] if ok else out['code']
    def args(self,name,off,n,engine='cpp20-pipeline'):
        return ('g','native','stream','--id','source','--out',str(self.base/name),'--data-plane','handle','--engine',engine,'--offset',str(off),'--length',str(n))
    def stream(self,name,off,n,engine='cpp20-pipeline',ok=True):
        return self.cmd(*self.args(name,off,n,engine),env=self.pipe,ok=ok)
    def check(self,name,r,n,h):
        self.assertEqual(r['bytes'],n);self.assertEqual(r['sha256'],h);self.assertLess(r['worker_peak_rss_bytes'],128*1024**2)
        with (self.base/name).open('rb') as f:self.assertEqual(hashlib.file_digest(f,'sha256').hexdigest(),h)
        (self.base/name).unlink()
        if r['engine']=='cpp20-pipeline':
            self.assertEqual(r['pipeline_profile']['ring_bytes'],3*CHUNK);self.assertGreaterEqual(r['pipeline_profile']['callbacks'],1)
    def test_01_ranges_and_ring_order(self):
        for i,(off,n) in enumerate(((2*GIB,64),(2*GIB+64,0),(CHUNK-13,2*CHUNK+47))):
            with self.file.open('rb') as f:f.seek(off);h=hashlib.sha256(f.read(n)).hexdigest()
            name='range%d.bin'%i;self.check(name,self.stream(name,off,n),n,h)
    def test_02_single_comparison(self):
        for engine in ('cpp20','cpp20-pipeline'):
            name=engine+'.bin';r=self.stream(name,0,2*GIB,engine);self.check(name,r,2*GIB,self.full_hash)
            print('SINGLE_JSON='+json.dumps(r),flush=True)
    def test_03_dual_comparison(self):
        for engine in ('cpp20','cpp20-pipeline'):
            t=time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                fs=[ex.submit(self.stream,'dual%d.bin'%i,i*GIB,GIB,engine) for i in range(2)]
                results=[f.result() for f in fs]
            dt=time.perf_counter()-t
            for i,r in enumerate(results):self.check('dual%d.bin'%i,r,GIB,self.hashes[i])
            print('DUAL_JSON='+json.dumps({'engine':engine,'bytes':2*GIB,'elapsed_seconds':dt,'throughput_mib_s':2048/dt,'workers':results}),flush=True)
    def test_04_ring_depths_and_callback_denial(self):
        from plugins.G.native_bridge import copy_native
        from common import Fault
        for buffers in (2,4):
            p=self.base/'abi.bin';seen=[];profile={}
            def deny(n):seen.append(n);raise Fault('SESSION_REVOKED','Test checkpoint denial')
            with self.file.open('rb',buffering=0) as src,p.open('w+b',buffering=0) as dst:
                with self.assertRaises(Fault) as e:copy_native(src,dst,0,32*1024**2,CHUNK,CHUNK,60,deny,buffers=buffers,profile=profile)
                self.assertEqual(e.exception.code,'SESSION_REVOKED')
            self.assertEqual(seen,[CHUNK]);self.assertEqual(p.stat().st_size,CHUNK);self.assertEqual(profile['ring_bytes'],buffers*CHUNK);p.unlink()
            with self.file.open('rb',buffering=0) as src,p.open('w+b',buffering=0) as dst:
                n,h=copy_native(src,dst,0,CHUNK+1,CHUNK,CHUNK,60,lambda _:None,buffers=buffers)
            with self.file.open('rb') as src:self.assertEqual(h,hashlib.sha256(src.read(CHUNK+1)).hexdigest())
            self.assertEqual(n,CHUNK+1);p.unlink()
    def test_05_admission_and_preflight(self):
        folder=self.base/'state'/'runtime';locks=[]
        try:
            for i in range(2):
                f=(folder/('stream-%d.lock'%i)).open('r+b');f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1);locks.append(f)
            self.assertEqual(self.stream('busy.bin',0,64,ok=False),'RUNTIME_BUSY')
        finally:
            for f in locks:f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1);f.close()
        self.assertFalse((self.base/'busy.bin').exists());self.assertEqual(self.stream('invalid.bin',2*GIB+65,1,ok=False),'OUT_OF_BOUNDS')
        p=self.base/'keep.bin';p.write_bytes(b'keep');self.assertEqual(self.stream('keep.bin',0,64,ok=False),'DESTINATION_EXISTS');self.assertEqual(p.read_bytes(),b'keep')
    def test_06_live_revocation(self):
        p=subprocess.Popen([sys.executable,str(ROOT/'cm.py'),*self.args('revoked.bin',0,2*GIB)],env=self.pipe,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+40
            while time.monotonic()<deadline and p.poll() is None:
                parts=list(self.base.glob('.cm-stream-*.part'))
                if parts and parts[0].stat().st_size>=CHUNK:break
                time.sleep(.02)
            else:self.fail('Transfer did not reach active write')
            self.cmd('auth','revoke',env=self.pipe)
            out,err=p.communicate(timeout=60);self.assertNotEqual(p.returncode,0,(out,err));self.assertEqual(json.loads(out)['code'],'SESSION_REVOKED')
            self.assertFalse((self.base/'revoked.bin').exists());self.assertFalse(list(self.base.glob('.cm-stream-*.part')))
        finally:
            if p.poll() is None:p.kill();p.communicate()
            self.cmd('auth','open',env=self.pipe)
    def test_07_old_python_handle_smoke(self):
        self.check('old.bin',self.stream('old.bin',2*GIB,64,'python'),64,hashlib.sha256(self.tail).hexdigest())
if __name__=='__main__':unittest.main(verbosity=2)
