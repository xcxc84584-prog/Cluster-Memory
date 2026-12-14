"""F integration: temporary state only; no user mounts or credentials."""
import unittest,tempfile,subprocess,sys,os,json,time,sqlite3
from pathlib import Path
from contextlib import closing
from common import request
from security_wire import mac
ROOT=Path(__file__).resolve().parents[1]

class FIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.base=Path(cls.tmp.name)
        cls.allowed=cls.base/'allowed'; cls.allowed.mkdir()
        cls.file=cls.allowed/'text.txt'; cls.file.write_bytes('a😀\r\n中'.encode())
        cls.fixed=cls.allowed/'fixed.bin'; cls.fixed.write_bytes(bytes(256))
        cls.env=dict(os.environ,CM_HOME=str(cls.base/'state'),CM_TRANSPORT='oneshot')
        cls.cmd('init','--root',str(cls.allowed))
        cls.cmd('g','space','mount','--id','text','--source',str(cls.file))
        cls.cmd('g','space','mount','--id','fixed','--source',str(cls.fixed))
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    @classmethod
    def cmd(cls,*args,ok=True):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*args],env=cls.env,cwd=ROOT,text=True,encoding='utf8',capture_output=True,timeout=120)
        x=json.loads(r.stdout)
        if (r.returncode==0)!=ok: raise AssertionError((args,x,r.stderr))
        return x['result'] if ok else x['code']
    def raw(self,r):
        p=subprocess.run([sys.executable,'-m','linker'],input=json.dumps(r),env=self.env,cwd=ROOT,text=True,encoding='utf8',capture_output=True,timeout=120)
        return json.loads(p.stdout)
    def session(self):
        return json.loads((self.base/'state'/'client'/'session.json').read_text())
    def signed(self,target,op,p):
        s=self.session(); r=request(target,op,p); sid=s['session_id']; r['auth']={'session_id':sid,'tag':mac(s['secret'],{'session_id':sid,'request':r})}; return r
    def payload(self):
        return dict(storage_id='text',resource='',format_ref='builtin-local@1.0.0',template='utf8',address=7)
    def f(self,*args,ok=True):
        return self.cmd('f',*args,'--id','text','--format','builtin-local@1.0.0','--template','utf8',ok=ok)
    def parent(self):
        r=self.signed('F','calculate',self.payload())
        self.assertEqual(self.raw(request('MainCore','auth.validate',{'request':r}))['status'],'success')
        return r
    def delegate(self,r,data=False,expected=None):
        return self.raw(request('MainCore','auth.delegate',dict(session_id=self.session()['session_id'],parent=r,include_data=data,expected_revision=expected)))
    def test_01_calculate_reverse(self):
        r=self.f('calculate','--address','7')
        self.assertEqual((r['coordinate']['L'],r['coordinate']['W']),(2,1))
        self.assertEqual(self.f('reverse','--coordinate',json.dumps(r['coordinate']))['address'],7)
        self.assertEqual(self.cmd('g','native','read','--id','text',ok=False),'ACCESS_DENIED')
    def test_02_fixed(self):
        r=self.cmd('f','calculate','--id','fixed','--format','builtin-local@1.0.0','--template','fixed','--row-bytes','128','--word-bytes','2','--address','130')
        self.assertEqual((r['coordinate']['L'],r['coordinate']['W']),(2,2))
    def test_03_unsigned_and_direct_g(self):
        self.assertEqual(self.raw(request('F','calculate',self.payload()))['code'],'AUTH_REQUIRED')
        p=dict(storage_id='text',resource='',format_ref='builtin-local@1.0.0',include_data=True,expected_revision=None)
        self.assertEqual(self.raw(self.signed('G','resource.snapshot',p))['code'],'ACCESS_DENIED')
    def test_04_scope_and_replay(self):
        parent=self.parent(); child=self.delegate(parent)['result']['request']
        self.assertEqual(self.raw(child)['status'],'success')
        self.assertEqual(self.raw(child)['code'],'REPLAY_DENIED')
        changed=dict(parent,payload=dict(parent['payload'],storage_id='fixed'))
        self.assertEqual(self.delegate(changed)['code'],'ACCESS_DENIED')
        child=self.delegate(parent)['result']['request']; child['payload']['resource']='other'
        self.assertEqual(self.raw(child)['code'],'INVALID_MAC')
    def test_05_version_change(self):
        r=self.f('calculate','--address','0'); original=self.file.read_bytes()
        try:
            self.file.write_bytes(original+b'!')
            self.assertEqual(self.f('reverse','--coordinate',json.dumps(r['coordinate']),ok=False),'REVISION_CHANGED')
        finally: self.file.write_bytes(original)
    def test_06_expired_parent(self):
        parent=self.parent(); child=self.delegate(parent)['result']['request']
        with closing(sqlite3.connect(self.base/'state'/'maincore.db')) as c:
            with c: c.execute('UPDATE f_parent SET expiry=? WHERE rid=?',(time.time()-1,parent['request_id']))
        self.assertEqual(self.raw(child)['code'],'ACCESS_DENIED')
    def test_07_attenuation(self):
        self.cmd('auth','open','--rwxd','0000')
        try: self.assertEqual(self.f('calculate','--address','0',ok=False),'ACCESS_DENIED')
        finally: self.cmd('auth','open','--rwxd','1000')
        try: self.assertEqual(self.f('calculate','--address','0')['coordinate']['L'],1)
        finally: self.cmd('auth','open')
    def test_08_format_and_limit(self):
        self.assertEqual(self.cmd('f','calculate','--id','text','--format','other@1.0.0','--template','utf8','--address','0',ok=False),'VERSION_MISMATCH')
        big=self.allowed/'big.txt'; big.write_bytes(b'x'*(1024*1024+1)); self.cmd('g','space','mount','--id','big','--source',str(big))
        self.assertEqual(self.cmd('f','calculate','--id','big','--format','builtin-local@1.0.0','--template','utf8','--address','0',ok=False),'RESOURCE_LIMIT')
    def test_09_revoked_child(self):
        parent=self.parent(); child=self.delegate(parent)['result']['request']
        self.cmd('auth','revoke')
        try: self.assertEqual(self.raw(child)['code'],'SESSION_REVOKED')
        finally: self.cmd('auth','open')
    def test_10_child_quota(self):
        parent=self.parent()
        for _ in range(4): self.assertEqual(self.delegate(parent)['status'],'success')
        self.assertEqual(self.delegate(parent)['code'],'RESOURCE_LIMIT')
if __name__=='__main__': unittest.main(verbosity=2)
