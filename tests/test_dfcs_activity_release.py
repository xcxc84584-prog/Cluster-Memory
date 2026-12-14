"""Actual CLI -> Linker -> MainCore -> G tests, isolated temporary state."""
import json,os,sqlite3,subprocess,sys,tempfile,time,unittest
from contextlib import closing
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

class ActivityDFCS(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.base=Path(t.name)
        self.env=dict(os.environ,CM_HOME=str(self.base/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        root=self.base/"allowed";root.mkdir();f=root/"source";f.write_bytes(b"hello")
        self.cmd("init","--root",str(root),"--diagnostic-read","--activity-certificates")
        self.cmd("g","space","mount","--id","src","--source",str(f))
        self.sid=self.cmd("auth","status")["session_id"]
    def cmd(self,*a,ok=True):
        x=subprocess.run([sys.executable,str(ROOT/"cm.py"),*a],env=self.env,cwd=ROOT,text=True,capture_output=True,timeout=90)
        result=json.loads(x.stdout);self.assertEqual(x.returncode==0,ok,(a,result,x.stderr))
        return result["result"] if ok else result["code"]
    def change(self,sql,params=()):
        with closing(sqlite3.connect(self.base/"state"/"maincore.db")) as c,c:c.execute(sql,params)
    def enqueue(self,id="one",delay="0",ok=True):
        return self.cmd("g","native","read","--id","src","--delivery","GT","--delivery-id",id,"--delay",delay,ok=ok)
    def poll(self,ok=True):
        return self.cmd("g","dfcs","poll","--mode","GT",ok=ok)
    def test_delivery_and_ack_consume_only_admissions(self):
        before=self.cmd("auth","status")["certificate"]["admissions"]
        self.enqueue()
        self.assertEqual(self.poll()["deliveries"][0]["delivery_id"],"one")
        self.cmd("g","dfcs","ack","--delivery-id","one")
        self.assertEqual(self.cmd("auth","status")["certificate"]["admissions"],before+3)
    def test_idle_and_budget(self):
        self.assertEqual(self.enqueue("late","3600",ok=False),"SESSION_DORMANT")
        self.change("UPDATE session_activity SET request_budget=admissions+2 WHERE sid=?",(self.sid,))
        self.assertEqual(self.enqueue("budget",ok=False),"SESSION_BUDGET_EXHAUSTED")
        self.change("UPDATE session_activity SET request_budget=4096 WHERE sid=?",(self.sid,))
        self.enqueue()
        self.change("UPDATE session_activity SET last_admitted=? WHERE sid=?",(time.time()-3601,self.sid))
        self.assertEqual(self.poll(ok=False),"SESSION_DORMANT")
        self.cmd("auth","open")
        self.assertEqual(self.poll()["deliveries"],[])
    def test_revoke_and_live_policy_ceiling(self):
        self.enqueue()
        # Policy version intentionally unchanged: VU must still enforce current ceiling.
        with closing(sqlite3.connect(self.base/"state"/"maincore.db")) as c,c:
            pol=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
            pol["max_rwxd"]="0100"
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(pol),))
        self.assertEqual(self.poll(ok=False),"ACCESS_DENIED")
        self.cmd("auth","revoke")
        self.assertEqual(self.poll(ok=False),"SESSION_REVOKED")

if __name__=="__main__":unittest.main()
