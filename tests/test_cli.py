import unittest,tempfile,subprocess,sys,os,json,sqlite3,base64,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class CLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.base=Path(cls.tmp.name); cls.allowed=cls.base/'allowed'; cls.allowed.mkdir(); cls.env=dict(os.environ,CM_HOME=str(cls.base/'state')); cls.file=cls.allowed/'test.txt'; cls.file.write_bytes(b'0123456789'); (cls.base/'outside.txt').write_text('private'); cls.cmd('init','--root',str(cls.allowed),'--diagnostic-read')
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    @classmethod
    def cmd(cls,*a,ok=True,env=None,input=None):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*a],env=env or cls.env,cwd=ROOT,text=True,input=input,capture_output=True,timeout=60); out=json.loads(r.stdout); assert (r.returncode==0)==ok,(a,r.stdout,r.stderr); return out['result'] if ok else out['code']
    def mount(self,id,source=None,*args): return self.cmd('g','space','mount','--id',id,'--source',str(source or self.file),*args)
    def test_01_mount_read_unmount(self):
        r=self.mount('file'); self.assertFalse(r['copied']); self.assertEqual(r['info']['size'],10); self.assertEqual(self.cmd('g','native','read','--id','file','--offset','2','--length','4')['data'],base64.b64encode(b'2345').decode()); self.cmd('g','space','unmount','--id','file'); self.assertEqual(self.file.read_bytes(),b'0123456789'); self.assertEqual(self.cmd('g','space','inspect','--id','file',ok=False),'SPACE_NOT_FOUND')
    def test_02_format_and_reuse(self):
        f=dict(id='agent-text',version='1.0.0',schema_version=1,adapter='local',layout='text',operations=['read']); self.cmd('g','format','declare','--stdin',input=json.dumps(f)); self.assertEqual(self.cmd('g','format','inspect','--format','agent-text@1.0.0'),f); self.mount('custom1',self.file,'--format','agent-text@1.0.0'); self.mount('custom2',self.file,'--format','agent-text@1.0.0'); self.assertEqual(self.cmd('g','format','declare','--stdin',input=json.dumps(f),ok=False),'FORMAT_EXISTS')
    def test_03_deny_write_and_unknown(self):
        self.assertEqual(self.cmd('g','space','mount','--id','rw','--source',str(self.file),'--mode','read-write',ok=False),'ACCESS_DENIED'); f=dict(id='bad',version='1',schema_version=1,adapter='arbitrary-command',layout='raw',operations=['read']); self.assertEqual(self.cmd('g','format','declare','--stdin',input=json.dumps(f),ok=False),'ADAPTER_REQUIRED')
    def test_04_root_and_traversal(self):
        self.assertEqual(self.cmd('g','space','mount','--id','out','--source',str(self.base/'outside.txt'),ok=False),'ACCESS_DENIED'); self.mount('dir',self.allowed); self.assertEqual(self.cmd('g','native','read','--id','dir','--resource','../outside.txt',ok=False),'ACCESS_DENIED'); self.assertIn('test.txt',self.cmd('g','native','list','--id','dir')['resources'])
    def test_05_sqlite(self):
        p=self.allowed/'test.db'; db=sqlite3.connect(p); db.execute('CREATE TABLE sample(id INTEGER)'); db.close(); self.mount('db',p,'--format','builtin-sqlite@1.0.0'); self.assertIn('sample',self.cmd('g','native','list','--id','db')['resources']); self.assertEqual(self.cmd('g','native','read','--id','db',ok=False),'UNSUPPORTED_OPERATION')
    @unittest.skipUnless(shutil.which('git'),'git unavailable')
    def test_06_git_snapshot(self):
        p=self.allowed/'repo'; p.mkdir(); subprocess.run(['git','init','-q',str(p)],check=True); (p/'readme.txt').write_text('first'); subprocess.run(['git','-C',str(p),'add','.'],check=True); subprocess.run(['git','-C',str(p),'-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','initial'],check=True); self.mount('git',p,'--format','builtin-git@1.0.0'); (p/'readme.txt').write_text('changed'); self.assertEqual(base64.b64decode(self.cmd('g','native','read','--id','git','--resource','readme.txt')['data']),b'first')
    def test_07_network_deny(self):
        self.assertEqual(self.cmd('g','space','mount','--id','web','--source','https://example.invalid/test',ok=False),'ACCESS_DENIED')
    def test_08_diagnostic_disabled(self):
        env=dict(self.env,CM_HOME=str(self.base/'state2')); self.cmd('init','--root',str(self.allowed),env=env); self.cmd('g','space','mount','--id','file','--source',str(self.file),env=env); self.assertEqual(self.cmd('g','native','read','--id','file',env=env,ok=False),'ACCESS_DENIED')
    def test_09_logs(self):
        self.cmd('g','space','list'); events=self.cmd('log','--limit','20')['events']; self.assertTrue(any(e['type']=='VU_NORMAL' and e.get('rwxd')=='1000' for e in events)); self.assertTrue(any(e['type']=='PERFORMANCE' for e in events)); self.assertTrue(all(e['timestamp'].endswith('+00:00') for e in events))
    def test_10_large_file_bounded(self):
        p=self.allowed/'large.bin'; size=16*1024**2
        with p.open('wb') as f: f.truncate(size)
        self.mount('large',p); r=self.cmd('g','native','read','--id','large','--offset',str(size-16),'--length','16'); self.assertEqual(r['length'],16); self.assertEqual(self.cmd('g','native','read','--id','large','--length','65537',ok=False),'OUT_OF_BOUNDS')
if __name__=='__main__': unittest.main(verbosity=2)
