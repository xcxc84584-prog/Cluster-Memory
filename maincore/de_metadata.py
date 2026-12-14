"""MainCore declaration admission, trusted-local opt-in beta.
No owner provisioning/instance/retrieval endpoint. Never accept caller grants.
"""
import datetime,json,time
from common import require,Fault
from security_wire import mask
from linker.managed_wire import digest
from linker.de_metadata_wire import validate
from linker.de_metadata import dispatch
from linker.de_abc_policy import command as normalize_command,authorize
from .security import schema
from .abc_admission import authenticate

def grant_schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_metadata_grant(
      eid TEXT NOT NULL,tecc TEXT NOT NULL,plugin TEXT NOT NULL,scope TEXT NOT NULL,
      policy_version INTEGER NOT NULL,declaration_rwxd TEXT NOT NULL,instance_rwxd TEXT NOT NULL,
      PRIMARY KEY(eid,tecc,plugin,scope))""")

def execute(c,r,pol,root):
    require(pol.get("de_beta_enabled") is True,"FEATURE_DISABLED","DE beta disabled")
    require((r.get("target"),r.get("operation"))==("MainCore","de.declaration"),"ACCESS_DENIED","DE route")
    require(type(r.get("auth")) is dict,"AUTH_REQUIRED","DE signed request required")
    p=r["payload"];need=validate(p)
    schema(c);grant_schema(c);c.commit()
    started=time.monotonic()
    def authority():
        current=c.execute("SELECT val FROM policy WHERE key='active'").fetchone()
        require(current is not None,"POLICY_CHANGED","Authority unavailable")
        live=json.loads(current[0])
        require(live.get("de_beta_enabled") is True and live["policy_version"]==pol["policy_version"],"POLICY_CHANGED","DE policy changed")
        sid,rid,trace,row,env=authenticate(c,r,live)
        grant=c.execute("SELECT policy_version,declaration_rwxd,instance_rwxd FROM de_metadata_grant WHERE eid=? AND tecc=? AND plugin=? AND scope=?",(row[0],env[1],p["plugin"],p["scope"])).fetchone()
        require(grant is not None and grant[0]==live["policy_version"],"ACCESS_DENIED","DE metadata scope not granted")
        cap=mask(row[2])&mask(live["max_rwxd"])&0b1101
        authorize(grant[1],need,cap)
        return sid,rid,trace,row[0],env[1],grant,row[3]
    def audit(kind,code,task=None):
        ts=datetime.datetime.now(datetime.timezone.utc).isoformat()
        c.execute("INSERT INTO logs(ts,event,body) VALUES(?,?,?)",(ts,kind,json.dumps(dict(type=kind,timestamp=ts,account=pol["principal"],operation="de.declaration",plugin=p["plugin"],action=p["action"],status=code,task=task,elapsed_ms=round((time.monotonic()-started)*1000,3),request_id=rid,trace_id=trace,rwxd=f"{need:04b}"))))
    sid=rid=trace=None
    try:
        # Commit admission separately: process failure is not automatic replay.
        with c:
            c.execute("BEGIN IMMEDIATE")
            initial=authority()
            sid,rid,trace,eid,tecc,grant,expiry=initial
            require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","DE request already accepted")
            require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<4096,"RESOURCE_LIMIT","Session request quota")
            c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,r["operation"],expiry))
            deadline=min(expiry,time.time()+30)
        with c:
            c.execute("BEGIN IMMEDIATE")
            def fence():
                require(time.time()<deadline,"PERMIT_EXPIRED","DE authority deadline")
                require(authority()==initial,"ACCESS_DENIED","DE authority changed")
                accepted=c.execute("SELECT trace,operation FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone()
                require(accepted==(trace,r["operation"]),"ACCESS_DENIED","DE admission receipt missing")
            fence()
            private_scope=digest([eid,tecc,p["scope"]])
            target=root/"de-metadata"
            target.mkdir(mode=0o700,exist_ok=True)
            normalized=normalize_command(p,rid)
            result=dispatch(p,private_scope,target,fence,normalized,rid)
            audit("VU_NORMAL","SUCCESS",result["diagnostic"]["task"])
            return result
    except Fault as exc:
        with c:audit("VU_WARNING",exc.code)
        raise
