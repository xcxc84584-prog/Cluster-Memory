import json,os,sqlite3,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from contextlib import closing
from plugins.G import dfcs_pool as pool
from common import Fault
ROOT=Path(__file__).resolve().parents[1]

class Batch(unittest.TestCase):
    def test_bound_and_preserve_live(self):
        with closing(sqlite3.connect(":memory:")) as c,c:
            c.execute("BEGIN IMMEDIATE");pool.schema(c)
            q=pool.Pool(c,pool.Scope("s","t",1,"1000"))
            for i in range(4):q.enqueue(str(i),"GT","f","src",1,2,100 if i==3 else 4,{"x":i},10000,100)
            r=pool.reclaim_batch(c,5,3600,2)
            self.assertEqual(r["expired"],2);self.assertTrue(r["batch_limited"])
            self.assertEqual(pool.reclaim_batch(c,5,3600,2)["expired"],1)
            self.assertEqual(c.execute("SELECT state FROM dfcs_delivery WHERE did='3'").fetchone()[0],"pending")
            self.assertEqual(pool.reclaim_batch(c,4000,3600,2)["expired"],1)
            self.assertEqual(pool.reclaim_batch(c,4000,3600,2)["receipts_removed"],2)
    def test_transaction_rollback(self):
        with closing(sqlite3.connect(":memory:")) as c:
            c.execute("BEGIN IMMEDIATE");pool.schema(c)
            q=pool.Pool(c,pool.Scope("s","t",1,"1000"));q.enqueue("a","GT","f","src",1,2,4,{"x":1},1000,10);c.commit()
            c.execute("BEGIN IMMEDIATE");pool.reclaim_batch(c,5,3600,2);c.rollback()
            self.assertEqual(c.execute("SELECT state FROM dfcs_delivery").fetchone()[0],"pending")

class CLI(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.base=Path(t.name);self.env=dict(os.environ,CM_HOME=str(self.base/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
    def cmd(self,*a,ok=True):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*a],env=self.env,cwd=ROOT,text=True,capture_output=True,timeout=90)
        x=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(a,x,p.stderr))
        return x["result"] if ok else x["code"]
    def test_owner_opt_in_and_no_unauthorized_tick(self):
        self.cmd("init")
        self.assertEqual(self.cmd("maintenance","tick",ok=False),"FEATURE_DISABLED")
    def test_durable_due_and_tuning_and_revoke(self):
        self.cmd("init","--maintenance","--activity-certificates")
        self.cmd("config","set","maintenance_interval_seconds","15")
        self.cmd("config","set","maintenance_batch","2")
        a=self.cmd("maintenance","tick");self.assertEqual(a["state"],"COMPLETED")
        b=self.cmd("maintenance","tick");self.assertEqual(b["state"],"NOT_DUE");self.assertEqual(b["runs"],1)
        s=self.cmd("maintenance","status");self.assertEqual(s["batch"],2);self.assertEqual(s["interval_seconds"],15)
        self.cmd("auth","open","--rwxd","1000")
        self.assertEqual(self.cmd("maintenance","tick",ok=False),"ACCESS_DENIED")
        self.cmd("auth","open")
        self.cmd("auth","revoke")
        self.assertEqual(self.cmd("maintenance","tick",ok=False),"SESSION_REVOKED")

if __name__=="__main__":unittest.main()
