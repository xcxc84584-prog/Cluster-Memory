import unittest,tempfile,subprocess,sys,os,json,time,sqlite3,base64
from pathlib import Path
from contextlib import closing
ROOT=Path(__file__).resolve().parents[1]
class DFCS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.base=Path(cls.tmp.name); cls.allowed=cls.base/'allowed'; cls.allowed.mkdir(); cls.env=dict(os.environ,CM_HOME=str(cls.base/'state')); cls.file=cls.allowed/'sample.bin'; cls.file.write_bytes(b'A'*4096); cls.cmd('init','--root',str(cls.allowed),'--diagnostic-read'); cls.cmd('g','space','mount','--id','sample','--source',str(cls.file))
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    @classmethod
    def cmd(cls,*a,ok=True):
        r=subprocess.run([sys.executable,str(ROOT/'cm.py'),*a],env=cls.env,cwd=ROOT,text=True,capture_output=True,timeout=90); out=json.loads(r.stdout); assert (r.returncode==0)==ok,(a,r.stdout,r.stderr); return out['result'] if ok else out['code']
    def read(self,*a,**kw): return self.cmd('g','native','read','--id','sample','--length','4096',*a,**kw)
    def poll(self,mode='UD',limit='4'): return self.cmd('g','dfcs','poll','--mode',mode,'--limit',limit)['deliveries']
    def ack(self,did,**kw): return self.cmd('g','dfcs','ack','--delivery-id',did,**kw)
    def test_01_dd(self):
        self.assertEqual(base64.b64decode(self.read()['data']),b'A'*4096); self.assertEqual(self.read('--delivery-id','bad',ok=False),'INVALID_DELIVERY')
    def test_02_ud_ack_idempotency(self):
        a=self.read('--delivery','UD','--delivery-id','ud1'); self.assertLess(a['stored_bytes'],a['raw_bytes']); self.assertTrue(self.read('--delivery','UD','--delivery-id','ud1')['duplicate'])
        self.assertEqual(self.read('--delivery','UD','--delivery-id','ud1','--offset','1',ok=False),'DELIVERY_CONFLICT')
        time.sleep(2.1); x=self.poll(); self.assertEqual(x[0]['delivery_id'],'ud1'); self.assertEqual(base64.b64decode(x[0]['result']['data']),b'A'*4096)
        self.assertEqual(self.poll()[0]['attempts'],2); self.assertFalse(self.ack('ud1')['duplicate']); self.assertTrue(self.ack('ud1')['duplicate']); self.assertEqual(self.poll(),[])
    def test_03_gt_order_and_deadline(self):
        later=self.read('--delivery','GT','--delivery-id','later','--delay','600'); self.assertGreater(later['due'],time.time()); self.assertEqual(self.ack('later',ok=False),'DELIVERY_NOT_READY')
        self.read('--delivery','GT','--delivery-id','first'); self.read('--delivery','GT','--delivery-id','second')
        self.assertEqual([x['delivery_id'] for x in self.poll('GT')],['first']); self.assertEqual(self.poll('GT')[0]['delivery_id'],'first'); self.ack('first'); self.assertEqual(self.poll('GT')[0]['delivery_id'],'second'); self.ack('second'); self.assertLess(time.time(),later['due'],'Fixture deadline elapsed under load'); self.assertEqual(self.poll('GT'),[])
    def test_04_pool_and_capacity(self):
        r=self.cmd('g','dfcs','stats'); self.assertEqual(len(r['pools']),16); self.assertEqual(r['pools'][0]['entries'],0); self.assertGreater(r['pools'][8]['entries'],0)
        p=self.base/'state'/'maincore.db'
        with closing(sqlite3.connect(p)) as c:
            row=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0]); old=dict(row); row['dfcs_capacity']=1; c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(row),)); c.commit()
            try: self.assertEqual(self.read('--delivery','UD','--delivery-id','full',ok=False),'RESOURCE_LIMIT')
            finally: c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(old),)); c.commit()
    def test_05_session_isolation(self):
        self.read('--delivery','UD','--delivery-id','private'); self.cmd('auth','open','--rwxd','1000'); self.assertEqual(self.poll(),[]); self.assertEqual(self.ack('private',ok=False),'DELIVERY_NOT_FOUND'); self.assertEqual(self.cmd('g','dfcs','stats')['active_bytes'],0)
    def test_06_revoked_delivery(self):
        self.read('--delivery','GT','--delivery-id','revoked'); self.cmd('auth','revoke'); self.assertEqual(self.cmd('g','dfcs','poll','--mode','GT',ok=False),'SESSION_REVOKED'); self.cmd('auth','open'); self.assertEqual(self.poll('GT'),[])
if __name__=='__main__': unittest.main(verbosity=2)
