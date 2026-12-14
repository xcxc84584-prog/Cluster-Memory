import unittest,tempfile,subprocess,sys,os,json,time,sqlite3,importlib
from pathlib import Path
from contextlib import closing
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from common import request
from security_wire import mac
class Security(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.base=Path(cls.tmp.name); cls.allowed=cls.base/'allowed'; cls.allowed.mkdir(); cls.env=dict(os.environ,CM_HOME=str(cls.base/'state')); cls.file=cls.allowed/'test.txt'; cls.file.write_text('fixture'); cls.cmd('init','--root',str(cls.allowed),'--diagnostic-read')
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    @classmethod
    def cmd(cls,*args,ok=True):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*args],env=cls.env,cwd=ROOT,text=True,capture_output=True,timeout=90); result=json.loads(r.stdout); assert (r.returncode==0)==ok,(args,r.stdout,r.stderr); return result['result'] if ok else result['code']
    def envelope(self,op='format.list',payload=None):
        s=json.loads((self.base/'state'/'client'/'session.json').read_text()); r=request('G',op,payload or {}); sid=s['session_id']; r['auth']={'session_id':sid,'tag':mac(s['secret'],{'session_id':sid,'request':r})}; return r
    def raw(self,r):
        p=subprocess.run([sys.executable,'-m','linker'],env=self.env,cwd=ROOT,text=True,input=json.dumps(r),capture_output=True,timeout=90); return json.loads(p.stdout)
    def test_01_calibration(self):
        s=self.cmd('auth','status'); self.assertEqual(len(s['tecc']),32); self.assertEqual(s['rwxd'],'1110'); self.assertNotIn('secret',s)
    def test_02_unsigned_and_tampered(self):
        self.assertEqual(self.raw(request('G','format.list',{}))['code'],'AUTH_REQUIRED')
        r=self.envelope(); r['operation']='space.list'; self.assertEqual(self.raw(r)['code'],'INVALID_MAC')
        r=self.envelope(); r['payload']['extra']=1; self.assertEqual(self.raw(r)['code'],'INVALID_MAC')
    def test_03_replay(self):
        r=self.envelope(); self.assertEqual(self.raw(r)['status'],'success'); self.assertEqual(self.raw(r)['code'],'REPLAY_DENIED')
    def test_04_attenuation(self):
        self.cmd('auth','open','--rwxd','1000'); self.cmd('g','format','list'); self.assertEqual(self.cmd('g','space','mount','--id','no-write','--source',str(self.file),ok=False),'ACCESS_DENIED')
        self.assertEqual(self.cmd('auth','open','--rwxd','1111',ok=False),'ACCESS_DENIED'); self.cmd('auth','open')
    def test_05_revocation(self):
        r=self.envelope(); self.cmd('auth','revoke'); self.assertEqual(self.raw(r)['code'],'SESSION_REVOKED'); self.assertEqual(self.cmd('g','format','list',ok=False),'SESSION_REVOKED'); self.cmd('auth','open')
    def test_06_expiry(self):
        r=self.envelope(); sid=r['auth']['session_id']
        with closing(sqlite3.connect(self.base/'state'/'maincore.db')) as c:
            with c: c.execute('UPDATE sessions SET expires=? WHERE sid=?',(time.time()-1,sid))
        self.assertEqual(self.raw(r)['code'],'SESSION_EXPIRED'); self.cmd('auth','open')
    def test_07_challenge_proof(self):
        s=json.loads((self.base/'state'/'client'/'session.json').read_text()); import hashlib
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from security_wire import canonical
        key=Ed25519PrivateKey.from_private_bytes((self.base/'state'/'client'/'environment.key').read_bytes()); eid=hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest()
        ch=self.raw(request('MainCore','auth.challenge',{'environment_id':eid,'rwxd':'1000'}))['result']; body={'environment_id':eid,'challenge':ch['challenge'],'rwxd':'1000'}
        self.assertEqual(self.raw(request('MainCore','auth.open',dict(body,signature='00'*64)))['code'],'INVALID_SIGNATURE')
        body['signature']=key.sign(canonical(body)).hex(); self.assertEqual(self.raw(request('MainCore','auth.open',body))['status'],'success')
        self.assertEqual(self.raw(request('MainCore','auth.open',body))['code'],'INVALID_CHALLENGE')
    def test_08_environment_revoke(self):
        self.cmd('auth','revoke','--environment'); self.assertEqual(self.cmd('auth','open',ok=False),'ENVIRONMENT_REVOKED'); self.assertEqual(self.cmd('auth','enroll',ok=False),'ENVIRONMENT_REVOKED')
if __name__=='__main__': unittest.main(verbosity=2)
