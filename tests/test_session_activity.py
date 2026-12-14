import json,os,tempfile,time,unittest
from contextlib import closing
from unittest.mock import patch
from common import Fault,request
from maincore.__main__ import dispatch,db
from maincore import session_activity_task as activity
from security_wire import canonical,mac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import hashlib

class Activation(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        env=patch.dict(os.environ,{"CM_HOME":tmp.name});env.start();self.addCleanup(env.stop)
        self.send("init",{"activity_certificates":True,"diagnostic":True})
        k=Ed25519PrivateKey.generate();pub=k.public_key().public_bytes_raw().hex()
        eid=hashlib.sha256(bytes.fromhex(pub)).hexdigest()
        self.send("auth.enroll",{"environment_id":eid,"public_key":pub})
        ch=self.send("auth.challenge",{"environment_id":eid,"rwxd":"1110"})
        p=dict(environment_id=eid,rwxd="1110",challenge=ch["challenge"])
        self.s=self.send("auth.open",dict(p,signature=k.sign(canonical(p)).hex()))
        self.sid=self.s["session_id"]
    def send(self,op,p):return dispatch(request("MainCore",op,p))
    def envelope(self,op="format.list",target="G",payload=None):
        r=request(target,op,payload or {})
        r["auth"]={"session_id":self.sid,"tag":mac(self.s["secret"],{"session_id":self.sid,"request":r})}
        return r
    def admit(self,r=None):return self.send("auth.validate",{"request":r or self.envelope()})
    def status(self):return self.send("auth.status",{"session_id":self.sid})["certificate"]
    def change(self,sql,args=()):
        with closing(db()) as c,c:c.execute(sql,args)
    def fault(self,code,fn):
        with self.assertRaises(Fault) as e:fn()
        self.assertEqual(e.exception.code,code)
    def test_activity_no_heartbeat_no_replay(self):
        self.assertEqual(self.status()["mode"],"activity")
        r=self.envelope();self.admit(r);s=self.status()
        self.assertEqual(s["admissions"],1)
        self.assertEqual(self.status(),s)
        self.fault("REPLAY_DENIED",lambda:self.admit(r))
        self.fault("UNSUPPORTED_OPERATION",lambda:self.admit(self.envelope("unknown")))
        bad=self.envelope();bad["auth"]["tag"]="0"*64
        self.fault("INVALID_MAC",lambda:self.admit(bad))
        self.assertEqual(self.status(),s)
    def test_budget_and_existing_checkpoint(self):
        self.change("UPDATE session_activity SET request_budget=1 WHERE sid=?",(self.sid,))
        r=self.envelope();self.admit(r)
        self.assertEqual(self.status()["state"],"EXHAUSTED")
        self.fault("SESSION_BUDGET_EXHAUSTED",self.admit)
        self.send("auth.check",dict(session_id=self.sid,request_id=r["request_id"],trace_id=r["trace_id"],operation=r["operation"],rwxd="1000"))
        self.assertEqual(self.status()["admissions"],1)
    def test_idle_absolute_and_revoke(self):
        self.change("UPDATE session_activity SET last_admitted=? WHERE sid=?",(time.time()-activity.IDLE_SECONDS-1,self.sid))
        self.fault("SESSION_DORMANT",self.admit)
        self.change("UPDATE session_activity SET last_admitted=? WHERE sid=?",(time.time(),self.sid))
        self.change("UPDATE sessions SET expires=? WHERE sid=?",(time.time()-1,self.sid))
        self.fault("SESSION_EXPIRED",self.admit)
        self.send("auth.revoke",{"session_id":self.sid})
        self.fault("SESSION_REVOKED",self.admit)
    def test_config_admission_and_clock(self):
        r=self.envelope("log.config.set","MainCore",{"key":"page_size","value":30})
        dispatch(r);self.assertEqual(self.status()["admissions"],1)
        self.change("UPDATE session_activity SET last_admitted=? WHERE sid=?",(time.time()+600,self.sid))
        self.fault("CLOCK_ROLLBACK",self.admit)

if __name__=="__main__":unittest.main()
