"""ABC-05D staged MainCore admission. Real existing Ed25519/session code, isolated DB."""
import hashlib,sqlite3,tempfile,time,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from common import Fault,request
from security_wire import canonical,mac
from linker.managed_wire import digest
from maincore.security import handle
from maincore.abc_admission import schema,admit,child
class Admission(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.c=sqlite3.connect(t.name+"/authority.db");self.addCleanup(self.c.close)
        self.pol=dict(principal="fixture",policy_version=1,max_rwxd="1111",session_ttl=3600)
        self.key=Ed25519PrivateKey.generate();pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.eid=hashlib.sha256(pub).hexdigest()
        self.auth("auth.enroll",dict(environment_id=self.eid,public_key=pub.hex()))
        self.s=self.open("1111")
        with self.c:schema(self.c)
        self.current=dict(S="S",F="F",V="a"*64,I=2,P=3)
        self.bodies=[{"command":"fixture"},{"anchor":"fixture"},{"footprint":"fixture"}]
    def auth(self,op,p):
        with self.c:return handle(self.c,op,p,self.pol)
    def open(self,rwxd):
        nonce=self.auth("auth.challenge",dict(environment_id=self.eid,rwxd=rwxd))["challenge"]
        p=dict(environment_id=self.eid,challenge=nonce,rwxd=rwxd)
        return self.auth("auth.open",dict(p,signature=self.key.sign(canonical(p)).hex()))
    def signed(self,target,op,p,trace=None,s=None):
        s=s or self.s;r=request(target,op,p,trace)
        r["auth"]=dict(session_id=s["session_id"],tag=mac(s["secret"],dict(session_id=s["session_id"],request=r)))
        return r
    def parent(self,action="UPDATE",s=None):
        ops={"READ":"read.plan","INSERT":"mutation.plan","UPDATE":"mutation.plan","DELETE":"delete.multi.plan"}
        steps=[dict(target=t,operation=o,payload_digest=digest(b)) for (t,o),b in zip([("A","command.normalize"),("C",ops[action]),("B","footprint.evaluate")],self.bodies)]
        return self.signed("ABC","ec.admit",dict(self.current,action=action,command_digest=digest(self.bodies[0]),steps=steps),s=s)
    def step(self,r,i,body=None,s=None,trace=None):
        x=r["payload"]["steps"][i]
        return self.signed(x["target"],x["operation"],dict(parent=r["request_id"],step=i,body=self.bodies[i] if body is None else body),trace or r["trace_id"],s)
    def fault(self,code,fn,*args):
        with self.assertRaises(Fault) as e:fn(*args)
        self.assertEqual(e.exception.code,code)
    def admit(self,r):return admit(self.c,r,self.pol,self.current)
    def child(self,r):return child(self.c,r,self.pol,self.current)
    def test_existing_session_tecc_and_order(self):
        r=self.parent();a=self.admit(r)
        self.assertEqual(a["tecc"],self.s["tecc"]);self.assertEqual(a["rwxd"],"0101")
        self.assertFalse(a["commit_authorized"])
        for i in range(3):self.assertEqual(self.child(self.step(r,i))["step"],i)
        self.assertEqual(self.c.execute("SELECT count(*) FROM abc_audit").fetchone()[0],4)
        self.assertEqual(self.c.execute("SELECT count(*) FROM accepted_requests").fetchone()[0],0)
    def test_replay(self):
        r=self.parent();self.admit(r);self.fault("REPLAY_DENIED",self.admit,r)
        x=self.step(r,0);self.child(x);self.fault("REPLAY_DENIED",self.child,x)
    def test_session_mask_and_ceiling(self):
        s=self.open("1000");self.fault("ACCESS_DENIED",self.admit,self.parent(s=s))
        r=self.parent("READ",s);self.assertEqual(self.admit(r)["rwxd"],"1000")
        self.pol["max_rwxd"]="0000";self.fault("ACCESS_DENIED",self.child,self.step(r,0,s=s))
    def test_tamper_scope_order(self):
        r=self.parent();r["payload"]["P"]=4;self.fault("INVALID_MAC",self.admit,r)
        r=self.parent();self.admit(r)
        self.fault("ACCESS_DENIED",self.child,self.step(r,1))
        self.fault("ACCESS_DENIED",self.child,self.step(r,0,{"command":"changed"}))
        self.fault("ACCESS_DENIED",self.child,self.step(r,0,trace="b"*32))
        self.child(self.step(r,0))
    def test_other_session_and_revoke(self):
        r=self.parent();self.admit(r);s=self.open("1111")
        self.fault("ACCESS_DENIED",self.child,self.step(r,0,s=s))
        self.auth("auth.revoke",dict(session_id=self.s["session_id"]))
        self.fault("SESSION_REVOKED",self.child,self.step(r,0))
    def test_generation_and_policy_version(self):
        r=self.parent();self.admit(r);self.current["P"]+=1
        self.fault("VERSION_CONFLICT",self.child,self.step(r,0))
        self.current["P"]-=1;self.pol["policy_version"]+=1
        self.fault("POLICY_CHANGED",self.child,self.step(r,0))
    def test_parent_expiration(self):
        r=self.parent();self.admit(r)
        with self.c:self.c.execute("UPDATE abc_admission SET expiry=?",(time.time()-1,))
        self.fault("ACCESS_DENIED",self.child,self.step(r,0))
    def test_command_digest_binding(self):
        r=self.parent();p=dict(r["payload"],command_digest="b"*64)
        self.fault("INVALID_REQUEST",self.admit,self.signed("ABC","ec.admit",p))
    def test_no_live_route(self):
        r=self.parent()
        self.fault("INVALID_AUTH",self.auth,"auth.validate",{"request":r})
        self.assertEqual(self.c.execute("SELECT count(*) FROM abc_admission").fetchone()[0],0)
if __name__=="__main__":unittest.main()
