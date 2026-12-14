"""DE declaration beta: signed MainCore/CLI integration and authority boundaries."""
import json,os,sqlite3,subprocess,sys,tempfile,unittest,time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from common import ROOT,Fault,call,request
from maincore.__main__ import dispatch
from maincore.de_metadata import grant_schema
from security_wire import mac
import security_client as auth

class MetadataRoute(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        env=patch.dict(os.environ,{"CM_HOME":tmp.name,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot","PYTHONUTF8":"1"})
        env.start();self.addCleanup(env.stop)
        dispatch(request("MainCore","init",{"roots":[],"hosts":[]}))
        self.enrolled=auth.enroll()
        with closing(sqlite3.connect(self.root/"maincore.db")) as c,c:
            p=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
            p.update(de_beta_enabled=True,max_rwxd="1101")
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
            grant_schema(c)
        auth.open_session("1101");self.sess=auth.session()
        self.grant("D","s","1101_auto","0000_auto")
        self.grant("E","s","1101_auto","0000_auto")
    def grant(self,plugin,scope,decl,instance,version=1):
        with closing(sqlite3.connect(self.root/"maincore.db")) as c,c:
            c.execute("INSERT OR REPLACE INTO de_metadata_grant VALUES(?,?,?,?,?,?,?)",
                (self.enrolled["environment_id"],self.enrolled["tecc"],plugin,scope,version,decl,instance))
    def payload(self,action="list",body=None,plugin="D",scope="s"):
        return dict(plugin=plugin,scope=scope,action=action,body={} if body is None else body)
    def create_body(self,id="auth",op="create",desc="description"):
        return dict(operation_id=op,id=id,name=id,description=desc)
    def signed(self,p,session=None):
        r=request("MainCore","de.declaration",p);s=session or self.sess
        r["auth"]=dict(session_id=s["session_id"],tag=mac(s["secret"],{"session_id":s["session_id"],"request":r}))
        return r
    def go(self,action="list",body=None,plugin="D",scope="s"):
        return dispatch(self.signed(self.payload(action,body,plugin,scope)))["result"]
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as e:fn(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def test_create_revise_deactivate(self):
        self.assertEqual(self.go("create",self.create_body()),dict(id="auth",revision=1))
        self.assertEqual(self.go("revise",dict(operation_id="rev",id="auth",expected=1,description="v2"))["revision"],2)
        self.go("deactivate",dict(operation_id="del",ref=dict(id="auth",revision=1),state="REVOKED"))
        self.assertEqual([i["state"] for i in self.go()["items"]],["REVOKED","ACTIVE"])
        self.fault("REVISION_CONFLICT",self.go,"revise",dict(operation_id="rev2",id="auth",expected=1,description="bad"))
    def test_plugin_scope_separation(self):
        self.go("create",self.create_body())
        self.assertEqual(self.go(plugin="E")["items"],[])
        self.fault("ACCESS_DENIED",self.go,scope="ungranted")
        self.grant("D","other","1000_auto","0000_auto")
        self.assertEqual(self.go(scope="other")["items"],[])
    def test_class_and_session_permissions(self):
        self.grant("D","s","0000_auto","1101_auto")
        self.fault("ACCESS_DENIED",self.go)
        self.fault("ACCESS_DENIED",self.go,"create",self.create_body())
        self.grant("D","s","1101_auto","0000_auto")
        auth.open_session("1000");self.sess=auth.session()
        self.fault("ACCESS_DENIED",self.go,"create",self.create_body())
        self.assertEqual(self.go()["items"],[])
    def test_revise_requires_write_and_delete(self):
        self.go("create",self.create_body())
        self.grant("D","s","1100_auto","0000_auto")
        self.fault("ACCESS_DENIED",self.go,"revise",dict(operation_id="rev",id="auth",expected=1,description="v2"))
        self.fault("ACCESS_DENIED",self.go,"deactivate",dict(operation_id="del",ref=dict(id="auth",revision=1),state="REVOKED"))
    def test_replay_mac_unsigned(self):
        p=self.payload("create",self.create_body());r=self.signed(p)
        dispatch(r);self.fault("REPLAY_DENIED",dispatch,r)
        r=self.signed(p);r["payload"]["body"]["description"]="tampered"
        self.fault("INVALID_MAC",dispatch,r)
        self.fault("AUTH_REQUIRED",dispatch,request("MainCore","de.declaration",p))
    def test_fresh_request_idempotency(self):
        b=self.create_body();self.assertEqual(self.go("create",b),self.go("create",b))
        self.fault("OPERATION_CONFLICT",self.go,"create",dict(b,description="changed"))
    def test_disabled_policy_and_stale_grant(self):
        self.grant("D","s","1101_auto","0000_auto",version=2)
        self.fault("ACCESS_DENIED",self.go)
        with closing(sqlite3.connect(self.root/"maincore.db")) as c,c:
            p=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0]);p["de_beta_enabled"]=False
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
        self.fault("FEATURE_DISABLED",self.go)
    def test_revoked_session_and_grant(self):
        with closing(sqlite3.connect(self.root/"maincore.db")) as c,c:
            c.execute("DELETE FROM de_metadata_grant WHERE plugin='D'")
        self.fault("ACCESS_DENIED",self.go)
        self.grant("D","s","1101_auto","0000_auto")
        auth.revoke()
        self.fault("SESSION_REVOKED",self.go)
    def test_composite_cursor(self):
        self.go("create",self.create_body())
        for rev in range(1,4):
            self.go("revise",dict(operation_id="r"+str(rev),id="auth",expected=rev,description="new"))
        out=[];cursor=None
        for _ in range(5):
            page=self.go(body=dict(after=cursor,limit=1));out.extend(page["items"]);cursor=page["next"]
            if cursor is None:break
        self.assertEqual([i["revision"] for i in out],[1,2,3,4])
    def test_instance_and_path_not_exposed(self):
        self.fault("UNSUPPORTED_OPERATION",self.go,"instance.query",{})
        self.fault("INVALID_REQUEST",dispatch,self.signed(dict(self.payload(),path="bad")))
        self.fault("INVALID_REQUEST",self.go,"create",dict(self.create_body(),scope="forged"))
        self.assertFalse((self.root/"de-metadata"/"D-fixture.sqlite3").exists())
    def test_late_expiry_rolls_back(self):
        from plugins.D.index_store import IndexStore
        folder=self.root/"isolated";folder.mkdir()
        fail=[False]
        def fence():
            if fail[0]:raise Fault("PERMIT_EXPIRED","test final fence")
        store=IndexStore(folder/"D-declarations.sqlite3",declaration_fence=fence)
        fail[0]=True
        self.fault("PERMIT_EXPIRED",store.declare,"s","op","auth","auth","desc")
        fail[0]=False
        self.assertEqual(store.declaration_page("s")["items"],[])
        self.assertEqual(store.declare("s","op","auth","auth","desc")["revision"],1)
        self.fault("NOT_READY",store.get,"s","i")
    def test_cli_and_audit(self):
        b=json.dumps(self.create_body()).encode()
        args=[sys.executable,str(ROOT/"cm.py"),"grammar","declaration","create","--scope","s","--stdin"]
        p=subprocess.run(args,input=b,capture_output=True,cwd=ROOT,timeout=40)
        self.assertEqual(p.returncode,0,p.stdout.decode(errors="replace"))
        self.assertEqual(json.loads(p.stdout)["result"]["result"]["revision"],1)
        self.assertEqual(self.go(plugin="E")["items"][0]["id"],"auth")
        with closing(sqlite3.connect(self.root/"maincore.db")) as c:
            logs=[json.loads(x[0]) for x in c.execute("SELECT body FROM logs WHERE event='VU_NORMAL'")]
        self.assertTrue(any(x.get("task")=="E_T002" for x in logs))

    def test_capacity_preserves_revocation(self):
        with patch("linker.de_metadata_wire.MAX_DECLARATIONS",1):
            self.go("create",self.create_body())
            self.fault("RESOURCE_LIMIT",self.go,"create",self.create_body("other","other-op"))
            self.go("deactivate",dict(operation_id="revoke",ref=dict(id="auth",revision=1),state="REVOKED"))
            self.assertEqual(self.go()["items"][0]["state"],"REVOKED")

    def test_standard_modes_and_pending(self):
        self.grant("D","s","1000_auto+0101_allow","0000_auto")
        self.assertEqual(self.go()["items"],[])
        self.fault("APPROVAL_REQUIRED",self.go,"create",self.create_body())
        self.assertEqual(self.go()["items"],[])
        self.grant("D","s","1100_auto+0001_allow","0000_auto")
        self.go("create",self.create_body())
        self.fault("APPROVAL_REQUIRED",self.go,"revise",dict(operation_id="rev",id="auth",expected=1,description="v2"))
        self.fault("APPROVAL_REQUIRED",self.go,"deactivate",dict(operation_id="del",ref=dict(id="auth",revision=1),state="REVOKED"))
        self.assertEqual(self.go()["items"][0]["revision"],1)
        self.assertEqual(self.go()["items"][0]["state"],"ACTIVE")

    def test_legacy_raw_mask_and_agent_fail_closed(self):
        self.grant("D","s","1101","0000_auto")
        self.fault("POLICY_MIGRATION_REQUIRED",self.go)
        self.grant("D","s","1101_agent","0000_auto")
        self.fault("ACCESS_DENIED",self.go)
        self.fault("ACCESS_DENIED",self.go,"create",self.create_body())
        self.grant("D","s","1100_auto+1000_allow","0000_auto")
        self.fault("POLICY_CONFLICT",self.go)
        self.grant("D","s","1000_auto+0001_agent","0000_auto")
        self.fault("INVALID_PERMISSION",self.go)
        self.grant("D","s","1101_auto","0000_auto")
        self.assertEqual(self.go()["items"],[])

    def test_a_command_binding_and_file_route_separation(self):
        from linker.de_abc_policy import command
        from linker.abc_fast_channel import resource
        from linker.de_metadata import dispatch as route
        from plugins.A.tasks.A_T001 import execute as normalize
        p=self.payload("create",self.create_body())
        cmd=command(p,"request")
        self.assertEqual(cmd["operation"],"CREATE")
        self.assertEqual(cmd["target"]["kind"],"metadata_declaration")
        self.assertNotIn("location_code",cmd)
        self.assertEqual(normalize(cmd)["command"],cmd)
        self.fault("UNSUPPORTED_TARGET",resource,cmd)
        changed=self.payload("create",self.create_body(desc="changed"))
        self.fault("HASH_MISMATCH",route,changed,"scope",self.root,lambda:None,cmd,"request")
        self.assertFalse((self.root/"D-declarations.sqlite3").exists())
