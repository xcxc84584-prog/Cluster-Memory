"""Real signed Owner -> MainCore -> G read regression, no mock policy."""
import hashlib,json,os,tempfile,unittest,base64,sqlite3,time,subprocess,sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from common import call,Fault,ROOT
import security_client as auth
from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask
from plugins.OwnerBroker.external_review import prepare_patch,inspect
from plugins.OwnerBroker.tasks.OB_T002 import ReadReview

class ExternalPolicy(unittest.TestCase):
    def test_cli_resume_verified_input(self):
        import sys,subprocess,json,hashlib
        self.replace([self.row(self.folder,"folder","1100_auto")])
        raw=b"resume"*100000
        target=self.folder/"resumed.txt"
        def chunk(offset,data,digest=hashlib.sha256(raw).hexdigest()):
            cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/"cm.py"),"g","native","create",
                 "--id","folder","--resource",target.name,"--stdin","--resume-size",str(len(raw)),
                 "--resume-sha256",digest,"--resume-offset",str(offset)]
            result=subprocess.run(cmd,input=data,capture_output=True,timeout=120)
            return json.loads(result.stdout)
        self.assertEqual(chunk(0,raw,"0"*64)["code"],"HASH_MISMATCH")
        self.assertEqual(chunk(0,raw[:120000])["result"]["next_offset"],120000)
        self.assertEqual(chunk(0,b"x")["code"],"OFFSET_CONFLICT")
        self.assertEqual(chunk(120000,raw)["code"],"OUT_OF_BOUNDS")
        self.assertFalse(target.exists())
        self.assertEqual(chunk(120000,raw[120000:])["result"]["state"],"committed")
        self.assertEqual(target.read_bytes(),raw)
        self.assertFalse(list((self.root/"state"/"write-streams").glob("*.part")))
    def test_stream_writeback(self):
        import io
        from linker.write_stream import stage
        self.replace([self.row(self.folder,"folder","1100_auto")])
        p=dict(storage_id="folder",resource="large.txt")
        data=b"abcdef"*800000
        with stage(io.BytesIO(data)) as d:
            self.signed("native.create",dict(p,data=d))
        before=self.signed("native.revision",p)
        with stage(io.BytesIO(data)) as d:
            req=dict(p,expected_revision=before["revision"],expected_sha256=before["sha256"],offset=90000,length=70000,data=d)
            self.denied("HASH_MISMATCH","native.patch",dict(req,data=dict(d,sha256="0"*64)))
            out=self.signed("native.patch",req)
        self.assertEqual((self.folder/"large.txt").read_bytes(),data[:90000]+data+data[160000:])
        self.assertEqual((Path(out["recovery"])/"previous.bin").read_bytes(),data)
        with stage(io.BytesIO(data)) as d:
            self.signed("native.replace",dict(p,data=d,expected_sha256=out["sha256"]))
        self.assertEqual((self.folder/"large.txt").read_bytes(),data)
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.folder=self.root/"docs";self.folder.mkdir()
        self.public=self.folder/"public.txt";self.public.write_bytes(b"public")
        self.private=self.folder/"private.txt";self.private.write_bytes(b"private")
        env=patch.dict(os.environ,CM_HOME=str(self.root/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        env.start();self.addCleanup(env.stop)
        self.key=Ed25519PrivateKey.generate()
        call("MainCore","init",dict(roots=[str(self.folder)],hosts=[],diagnostic=True,
             owner_policy_public_key=self.key.public_key().public_bytes_raw().hex(),locator_enabled=True,external_lists_enabled=True))
        auth.enroll();auth.open_session("1110")
        self.signed("space.mount",dict(storage_id="folder",source=str(self.folder)))
        self.signed("space.mount",dict(storage_id="alias",source=str(self.private)))

    def signed(self,op,p,session=None):
        return call("G",op,p,session=session or auth.session())
    def denied(self,code,op,p,session=None):
        with self.assertRaises(Fault) as err:self.signed(op,p,session)
        self.assertEqual(err.exception.code,code)
    def row(self,path,kind,permission):
        return dict(path=str(path),kind=kind,permission=permission)
    def replace(self,patches,expected=None):
        b=ApprovalTask(call,self.key,lambda _:True)
        d=b.VU()
        q=dict(schema="cm-external-policy-proposal/1",owner_review_state=hashlib.sha256(d["state_id"].encode("ascii")).hexdigest(),
               expected_policy_version=d["policy_version"] if expected is None else expected,patches=patches)
        draft=prepare_patch(q,d,inspect(call,self.key,d))
        ticket=b.prepare(draft)
        out=b.AE(ticket["request_id"],ticket["digest"])
        auth.open_session("1110")
        return out
    def read(self,storage,resource):
        return base64.b64decode(self.signed("native.read",dict(storage_id=storage,resource=resource,length=64))["data"])
    def test_nearest_folder_deny_alias_restore_and_revoke(self):
        self.assertEqual(self.read("folder","private.txt"),b"private")
        old=auth.session()
        result=self.replace([self.row(self.folder,"folder","1000_auto"),self.row(self.private,"file","0000_auto")])
        self.assertEqual(len(result["external_rules"]),2)
        self.denied("POLICY_CHANGED","native.read",dict(storage_id="alias",length=64),old)
        self.assertEqual(self.read("folder","public.txt"),b"public")
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="folder",resource="private.txt",length=64))
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="alias",length=64))
        self.assertEqual(self.signed("native.list",dict(storage_id="folder"))["resources"],["public.txt"])
        tree=self.signed("space.list",{"view":"permission-tree"})
        self.assertEqual(tree["permissions"]["alias"]["permission"],"0000_auto")
        self.assertEqual(tree["permissions"]["folder"]["permission"],"1000_auto")
        self.replace([self.row(self.private,"file",None)])
        self.assertEqual(self.read("alias",""),b"private")
        self.replace([self.row(self.private,"file","1000_allow")])
        self.denied("APPROVAL_REQUIRED","native.read",dict(storage_id="alias",length=64))
        self.assertNotIn("b_external_rules",call("MainCore","policy.get",{}))
        self.assertEqual(self.private.read_bytes(),b"private")
    def allow_policy(self):
        self.replace([self.row(self.folder,"folder","1000_auto"),self.row(self.private,"file","1000_allow")])
        return dict(storage_id="alias",resource="",offset=0,length=3,delivery="DD")
    def review(self,params,session=None):
        self.denied("APPROVAL_REQUIRED","native.read",params,session)
        host=ReadReview(call,self.key)
        rows=host.list()
        self.assertTrue(rows)
        return host,rows[-1]
    def decide(self,host,row,decision="approve"):
        return host.AE(row["review_id"],row["digest"],decision,lambda:True)
    def test_one_shot_exact_read_scope_and_no_key_bypass(self):
        p=self.allow_policy()
        host,row=self.review(p)
        self.assertEqual(row["request"]["path"],str(self.private))
        self.assertEqual(row["request"]["length"],3)
        self.assertNotIn("secret",str(row))
        self.assertEqual(len(host.list()),1)
        with self.assertRaises(Fault) as err:
            ReadReview(call,Ed25519PrivateKey.generate()).list()
        self.assertEqual(err.exception.code,"ACCESS_DENIED")
        with self.assertRaises(Fault):
            call("B","read-review.decide",{"review_id":row["review_id"]},session=auth.session())
        self.assertEqual(self.decide(host,row)["state"],"approved")
        with self.assertRaises(Fault):self.decide(host,row)
        self.denied("APPROVAL_REQUIRED","native.read",dict(p,offset=1))
        self.denied("APPROVAL_REQUIRED","native.read",dict(p,storage_id="folder",resource="private.txt"))
        self.denied("APPROVAL_REQUIRED","native.read",dict(p,delivery="UD",delivery_id="deferred"))
        self.assertEqual(base64.b64decode(self.signed("native.read",p)["data"]),b"pri")
        self.denied("APPROVAL_REQUIRED","native.read",p)
    def test_concurrent_consumption_exactly_once(self):
        p=self.allow_policy();host,row=self.review(p)
        self.decide(host,row)
        session=auth.session()
        def attempt(_):
            try:return base64.b64decode(self.signed("native.read",p,session)["data"])
            except Fault as exc:return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(attempt,range(2)))
        self.assertCountEqual(out,[b"pri","APPROVAL_REQUIRED"])
    def test_denied_changed_expired_and_stale_session(self):
        p=self.allow_policy()
        host,row=self.review(p)
        self.assertEqual(self.decide(host,row,"deny")["state"],"denied")
        self.denied("ACCESS_DENIED","native.read",p)
        changed=dict(p,offset=1)
        host,row=self.review(changed)
        self.private.write_bytes(b"new data and size")
        with self.assertRaises(Fault) as err:self.decide(host,row)
        self.assertEqual(err.exception.code,"REVISION_CHANGED")
        expired=dict(p,offset=2);host=ReadReview(call,self.key)
        self.denied("APPROVAL_REQUIRED","native.read",expired)
        row=next(x for x in host.list() if x["request"]["offset"]==2)
        # Fault injection: expire one durable row without sleeping.
        with closing(sqlite3.connect(self.root/"state"/"maincore.db")) as db, db:
            db.execute("UPDATE external_read_review SET expires=? WHERE id=?",(time.time()-1,row["review_id"]))
        with self.assertRaises(Fault) as err:self.decide(host,row)
        self.assertEqual(err.exception.code,"PERMIT_EXPIRED")
        stale=dict(p,offset=3)
        self.denied("APPROVAL_REQUIRED","native.read",stale)
        row=next(x for x in host.list() if x["request"]["offset"]==3)
        self.decide(host,row)
        session=auth.session()
        auth.open_session("1110")
        self.denied("APPROVAL_REQUIRED","native.read",stale)
        # A signed approval for the old session cannot migrate to the new one.
        self.replace([self.row(self.private,"file","0000_auto")])
        self.denied("POLICY_CHANGED","native.read",stale,session)
        self.denied("ACCESS_DENIED","native.read",stale)
    def test_agent_provenance_create_replace_delete_and_recovery(self):
        self.replace([self.row(self.folder,"folder","1101_agent")])
        auth.open_session("1111")
        def req(name,**fields):return dict(storage_id="folder",resource=name,**fields)
        def encode(data):return base64.b64encode(data).decode("ascii")
        def sha(data):return hashlib.sha256(data).hexdigest()
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="folder",resource="public.txt",length=64))
        self.denied("ACCESS_DENIED","native.replace",req("public.txt",expected_sha256=sha(b"public"),data=encode(b"fake")))
        self.denied("ACCESS_DENIED","native.delete",req("public.txt",expected_sha256=sha(b"public")))
        self.denied("DESTINATION_EXISTS","native.create",req("public.txt",data=encode(b"fake")))
        self.denied("INVALID_RESOURCE","native.create",req("../escape.txt",data=encode(b"fake")))
        self.denied("INVALID_REQUEST","native.create",req("fake.txt",data=encode(b"fake"),agent_created=True))
        made=self.signed("native.create",req("created.txt",data=encode(b"created")))
        self.assertTrue(made["agent_created"])
        self.signed("space.mount",dict(storage_id="created-alias",source=str(self.folder/"created.txt")))
        tree=self.signed("space.list",{"view":"permission-tree"})
        self.assertEqual(tree["permissions"]["created-alias"]["provenance"],"VERIFIED")
        self.assertEqual(tree["permissions"]["alias"]["provenance"],"NOT_VERIFIED")
        self.assertEqual(tree["permissions"]["folder"]["provenance"],"CONDITIONAL")
        self.assertEqual(self.read("folder","created.txt"),b"created")
        self.assertEqual(self.signed("native.revision",req("created.txt"))["sha256"],sha(b"created"))
        auth.open_session("1111")
        self.assertEqual(self.read("folder","created.txt"),b"created")
        self.denied("VERSION_CONFLICT","native.replace",req("created.txt",expected_sha256=sha(b"wrong"),data=encode(b"updated")))
        changed=self.signed("native.replace",req("created.txt",expected_sha256=sha(b"created"),data=encode(b"updated")))
        self.assertTrue(changed["agent_created"])
        self.assertEqual((Path(changed["recovery"])/"previous.bin").read_bytes(),b"created")
        self.assertEqual(self.read("folder","created.txt"),b"updated")
        auth.open_session("1110")
        self.denied("ACCESS_DENIED","native.delete",req("created.txt",expected_sha256=sha(b"updated")))
        auth.open_session("1111")
        deleted=self.signed("native.delete",req("created.txt",expected_sha256=sha(b"updated")))
        self.assertEqual(deleted["state"],"quarantined")
        self.assertFalse((self.folder/"created.txt").exists())
        self.assertEqual((Path(deleted["recovery"])/"previous.bin").read_bytes(),b"updated")
        self.denied("ACCESS_DENIED","space.mount",dict(storage_id="recovery",source=deleted["recovery"]))
        self.assertEqual(self.public.read_bytes(),b"public")
        self.signed("native.create",req("tampered.txt",data=encode(b"own")))
        (self.folder/"tampered.txt").write_bytes(b"external modification")
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="folder",resource="tampered.txt",length=64))
        self.denied("ACCESS_DENIED","native.replace",req("tampered.txt",expected_sha256=sha(b"external modification"),data=encode(b"takeover")))
    def test_external_auto_cas_and_delete_ceiling(self):
        def req(**fields):return dict(storage_id="folder",resource="public.txt",**fields)
        def sha(x):return hashlib.sha256(x).hexdigest()
        self.denied("ACCESS_DENIED","native.replace",req(expected_sha256=sha(b"public"),data="eA=="))
        self.replace([self.row(self.folder,"folder","1101_auto")])
        # Explicit external D does not expand the unrelated MainCore ceiling.
        self.assertEqual(call("MainCore","policy.get",{})["max_rwxd"],"1110")
        auth.open_session("1111")
        p=req(expected_sha256=sha(b"public"),data="eA==")
        session=auth.session()
        def attempt(_):
            try:return self.signed("native.replace",p,session)["state"]
            except Fault as e:return e.code
        with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(attempt,range(2)))
        self.assertCountEqual(out,["committed","VERSION_CONFLICT"])
        self.assertEqual(self.public.read_bytes(),b"x")
        self.assertFalse(self.signed("native.revision",req())["agent_created"])
        gone=self.signed("native.delete",req(expected_sha256=sha(b"x")))
        self.assertEqual((Path(gone["recovery"])/"previous.bin").read_bytes(),b"x")
        self.replace([self.row(self.folder,"folder","1000_auto")])
        with self.assertRaises(Fault):auth.open_session("1111")
    def test_pinned_range_patch_and_stale_revision(self):
        self.replace([self.row(self.folder,"folder","1100_auto")])
        p=dict(storage_id="folder",resource="public.txt")
        before=self.signed("native.revision",p)
        req=dict(p,expected_revision=before["revision"],expected_sha256=before["sha256"],offset=1,length=3,data="WA==")
        self.denied("OUT_OF_BOUNDS","native.patch",dict(req,offset=6,length=1))
        self.denied("REVISION_CHANGED","native.patch",dict(req,expected_revision="0"*64))
        result=self.signed("native.patch",req)
        self.assertEqual(self.public.read_bytes(),b"pXic")
        self.assertEqual((Path(result["recovery"])/"previous.bin").read_bytes(),b"public")
        after=self.signed("native.revision",p)
        self.assertEqual(result["revision"],after["revision"])
        self.assertNotEqual(after["revision"],before["revision"])
        self.assertEqual(result["index_status"],"REVALIDATION_REQUIRED")
        self.denied("VERSION_CONFLICT","native.patch",req)
        self.denied("REVISION_CHANGED","native.patch",dict(req,expected_sha256=after["sha256"]))
        self.replace([self.row(self.folder,"folder","1000_auto")])
        self.denied("ACCESS_DENIED","native.patch",dict(req,expected_revision=after["revision"],expected_sha256=after["sha256"]))
    def test_agent_created_external_list_refresh_and_stale_hash(self):
        from linker.de_file_wire import CONTRACT
        self.replace([self.row(self.folder,"folder","1100_agent")])
        fmt="builtin-local@1.0.0";cv="unicode-codepoint/1"
        call("F","function.bind",dict(format_ref=fmt,function_id="utf8@1.0.0",coordinate_version=cv),session=auth.session())
        for plugin,kind in (("D","tag"),("E","grammar")):
            def content(w):
                element=dict(kind="coordinate",point=dict(S="source",F="doc",L=1,W=w,V="a"*64))
                declaration=dict(id="AUTH",revision=1)
                body=dict(data=[dict(id="d",element=element)])
                if kind=="tag":body["declaration"]=declaration
                else:body.update(key=element,describe=[dict(target="d",declaration=declaration)])
                return json.dumps(dict(contract=CONTRACT,kind=kind,items=[dict(id="i",body=body)])).encode()
            p=dict(storage_id="folder",resource=kind+".json")
            self.signed("native.create",dict(p,data=base64.b64encode(content(1)).decode("ascii")))
            scope=dict(p,format_ref=fmt)
            a=call(plugin,"list.inspect",scope,session=auth.session())
            self.assertFalse(a["actionable"]);self.assertEqual(a["target_identity"],"NOT_VERIFIED")
            old=a["source"]["sha256"]
            self.signed("native.replace",dict(p,expected_sha256=old,data=base64.b64encode(content(2)).decode("ascii")))
            with self.assertRaises(Fault) as err:call(plugin,"list.inspect",dict(scope,expected_sha256=old),session=auth.session())
            self.assertEqual(err.exception.code,"REVISION_CHANGED")
            fresh=call(plugin,"list.inspect",scope,session=auth.session())
            self.assertNotEqual(a["source"]["revision"],fresh["source"]["revision"])
            self.assertEqual(int(fresh["document"]["items"][0]["body"]["data"][0]["element"]["point"]["W"]),2)
            body=fresh["document"]["items"][0]["body"]
            key=body["declaration"] if plugin=="D" else body["key"]
            cp=subprocess.run([sys.executable,str(ROOT/"cm.py"),plugin.lower(),"list","query","--id","folder","--resource",p["resource"],"--format",fmt,"--key",json.dumps(key),"--limit","1"],capture_output=True,cwd=ROOT,timeout=120)
            parsed=json.loads(cp.stdout);self.assertEqual(cp.returncode,0,parsed)
            self.assertEqual(parsed["result"]["items"][0]["id"],"i");self.assertFalse(parsed["result"]["actionable"])
    @unittest.skipUnless(os.name=="nt","Integrated C/F locator requires Windows")
    def test_coordinate_patch_uses_real_c_f_and_rejects_stale_points(self):
        self.replace([self.row(self.folder,"folder","1100_agent")])
        p=dict(storage_id="folder",resource="coordinate.txt")
        raw="甲乙丙".encode("utf8")
        self.signed("native.create",dict(p,data=base64.b64encode(raw).decode("ascii")))
        fmt="builtin-local@1.0.0";cv="unicode-codepoint/1"
        binding=call("F","function.bind",dict(format_ref=fmt,function_id="utf8@1.0.0",coordinate_version=cv),session=auth.session())
        scope=dict(p,format_ref=fmt,coordinate_version=cv,binding_token=binding["binding_token"])
        a=call("C","locate.calculate",dict(scope,address=0),session=auth.session())
        z=call("C","locate.calculate",dict(scope,address=3),session=auth.session())
        before=self.signed("native.revision",p)
        self.assertEqual(a["revision"],before["revision"])
        args=[sys.executable,str(ROOT/"cm.py"),"c","patch","--id",p["storage_id"],"--resource",p["resource"],
              "--format",fmt,"--coordinate-version",cv,"--binding-token",binding["binding_token"],
              "--start-coordinate",json.dumps(a["coordinate"]),"--end-coordinate",json.dumps(z["coordinate"]),
              "--expected-sha256",before["sha256"],"--stdin"]
        cp=subprocess.run(args,input="新".encode("utf8"),capture_output=True,cwd=ROOT,timeout=180)
        result=json.loads(cp.stdout)
        self.assertEqual(cp.returncode,0,result)
        self.assertEqual(self.read("folder","coordinate.txt"),"新乙丙".encode("utf8"))
        self.assertEqual(result["result"]["geometry"]["length"],3)
        with self.assertRaises(Fault) as err:call("C","locate.reverse",dict(scope,coordinate=a["coordinate"]),session=auth.session())
        self.assertEqual(err.exception.code,"REVISION_CHANGED")
        fresh=call("C","locate.calculate",dict(scope,address=0),session=auth.session())
        self.assertNotEqual(fresh["revision"],a["revision"])
    def test_pinned_range_read_and_stale_digest(self):
        self.replace([self.row(self.folder,"folder","1100_auto")])
        p=dict(storage_id="folder",resource="public.txt")
        before=self.signed("native.revision",p)
        request=dict(p,offset=1,length=3,expected_revision=before["revision"],expected_sha256=before["sha256"])
        result=self.signed("native.range",request)
        self.assertEqual(base64.b64decode(result["data"]),b"ubl")
        self.assertEqual(result["source_authorization"],"READ_VERIFIED")
        self.assertFalse(result["mutation_authorized"])
        self.denied("REVISION_CHANGED","native.range",dict(request,expected_sha256="0"*64))
        self.denied("OUT_OF_BOUNDS","native.range",dict(request,offset=6,length=1))
        self.replace([self.row(self.public,"file","1000_allow")])
        self.denied("APPROVAL_REQUIRED","native.range",request)
        self.replace([self.row(self.public,"file","0100_auto")])
        self.denied("ACCESS_DENIED","native.range",request)
    @unittest.skipUnless(os.name=="nt","Integrated C/F locator requires Windows")
    def test_external_list_retrieve_reindex_real_closed_loop(self):
        from linker.de_file_wire import CONTRACT
        from linker.external_list_client import execute
        self.replace([self.row(self.folder,"folder","1100_agent")])
        fmt="builtin-local@1.0.0";cv="unicode-codepoint/1"
        bind=call("F","function.bind",dict(format_ref=fmt,function_id="utf8@1.0.0",coordinate_version=cv),session=auth.session())
        token=bind["binding_token"]
        target=dict(storage_id="folder",resource="target.txt")
        self.signed("native.create",dict(target,data=base64.b64encode(b"alpha beta gamma").decode("ascii")))
        def locate(address):
            return call("C","locate.calculate",dict(target,format_ref=fmt,coordinate_version=cv,binding_token=token,address=address),session=auth.session())["coordinate"]
        old=dict(kind="coordinate_range",start=locate(0),end=locate(5))
        declaration=dict(id="AUTH",revision=1)
        entries={}
        for plugin,kind in (("D","tag"),("E","grammar")):
            body=dict(data=[dict(id="d",element=old)])
            if plugin=="D":body["declaration"]=declaration
            else:body.update(key=old,describe=[dict(target="d",declaration=declaration)])
            ls=dict(storage_id="folder",resource=kind+".json")
            doc=dict(contract=CONTRACT,kind=kind,items=[dict(id="i",body=body)])
            self.signed("native.create",dict(ls,data=base64.b64encode(json.dumps(doc).encode()).decode("ascii")))
            entries[plugin]=dict(ls,format_ref=fmt)
        def cli(plugin,action,p):
            args=[sys.executable,str(ROOT/"cm.py"),plugin.lower(),"list",action]
            for k,value in p.items():
                flag={"storage_id":"id","format_ref":"format"}.get(k,k.replace("_","-"))
                args.extend(["--"+flag,str(value)])
            cp=subprocess.run(args,capture_output=True,cwd=ROOT,timeout=240)
            out=json.loads(cp.stdout);self.assertEqual(cp.returncode,0,out)
            return out["result"]
        def pins(plugin):
            scope=entries[plugin]
            x=call(plugin,"list.inspect",scope,session=auth.session())
            v=self.signed("native.revision",target)
            return dict(scope,expected_sha256=x["source"]["sha256"],expected_binding=token,
                        instance_id="i",data_id="d",target_id=target["storage_id"],target_resource=target["resource"],
                        target_format=fmt,target_binding=token,coordinate_version=cv,target_revision=v["revision"],target_sha256=v["sha256"])
        for plugin in entries:
            p=pins(plugin)
            q=execute(plugin,"query",dict(entries[plugin],key=declaration if plugin=="D" else old,mode="EXACT",after="",limit=1),auth.session())
            self.assertEqual(q["items"][0]["id"],"i");self.assertFalse(q["actionable"])
            x=execute(plugin,"retrieve",p,auth.session())
            self.assertEqual(base64.b64decode(x["data"]),b"alpha")
            self.assertFalse(x["mutation_authorized"])
        v=self.signed("native.revision",target)
        self.signed("native.patch",dict(target,expected_revision=v["revision"],expected_sha256=v["sha256"],offset=0,length=5,data=base64.b64encode(b"ALPHA!").decode("ascii")))
        for plugin in entries:
            p=pins(plugin)
            with self.assertRaises(Fault) as err:execute(plugin,"retrieve",p,auth.session())
            self.assertEqual(err.exception.code,"REVISION_CHANGED")
            repair=dict(p,start_offset=0,end_offset=6,expected_range_sha256=hashlib.sha256(b"ALPHA!").hexdigest())
            with self.assertRaises(Fault) as err:execute(plugin,"reindex",dict(repair,expected_range_sha256="0"*64),auth.session())
            self.assertEqual(err.exception.code,"VERSION_CONFLICT")
            if plugin=="D":
                from plugins.HTTPGateway.tasks.HG_T006 import AE
                from plugins.HTTPGateway.tasks.HG_T005 import Scope
                import secrets
                # Real signed core via the HTTP projection; no mock proof.
                scope=Scope(call)
                request=dict(kind="tag",view="plan",**entries[plugin],
                             expected_sha256=p["expected_sha256"],expected_binding=p["expected_binding"],
                             instance_id="i",data_id="d",target_resource=target["resource"],
                             start_offset="0",end_offset="6")
                before=(self.folder/"tag.json").read_bytes()
                plan=AE(request,scope,secrets.token_hex(16))
                self.assertEqual(plan["text"],"ALPHA!")
                self.assertEqual(plan["target_identity"],"VERIFIED_NEW_RANGE")
                self.assertFalse(plan["mutation_authorized"])
                self.assertEqual(plan["proposal"]["parameters"],repair)
                self.assertEqual((self.folder/"tag.json").read_bytes(),before)
            result=cli(plugin,"reindex",repair) if plugin=="D" else execute(plugin,"reindex",repair,auth.session())
            self.assertEqual(result["grammar_key_updated"],plugin=="E")
            with self.assertRaises(Fault) as err:execute(plugin,"retrieve",p,auth.session())
            self.assertEqual(err.exception.code,"REVISION_CHANGED")
            fresh=pins(plugin)
            self.assertEqual(base64.b64decode((cli(plugin,"retrieve",fresh) if plugin=="D" else execute(plugin,"retrieve",fresh,auth.session()))["data"]),b"ALPHA!")
            if plugin=="E":
                q=execute(plugin,"query",dict(entries[plugin],key=result["new_element"],mode="EXACT",after="",limit=1),auth.session())
                self.assertEqual(q["items"][0]["id"],"i")
        auth.open_session("1000")
        p=pins("D")
        with self.assertRaises(Fault) as err:execute("D","reindex",dict(p,start_offset=0,end_offset=6,expected_range_sha256=hashlib.sha256(b"ALPHA!").hexdigest()),auth.session())
        self.assertEqual(err.exception.code,"ACCESS_DENIED")
    def test_unsupported_modes_wrong_state_and_empty_overlay(self):
        for permission in ("0010_auto","0100_allow","0001_allow","1000_auto+1000_agent"):
            with self.assertRaises(Fault):self.replace([self.row(self.private,"file",permission)])
        d=call("B","ui.descriptor",{})
        with self.assertRaises(Fault):self.replace([self.row(self.private,"file","1000_auto")],expected=d["policy_version"]+1)
        b=ApprovalTask(call,self.key,lambda _:True)
        ticket=b.prepare(dict(expected_policy_version=d["policy_version"],rules=[],external_rules=[]))
        b.AE(ticket["request_id"],ticket["digest"])
        auth.open_session("1110")
        self.denied("ACCESS_DENIED","native.read",dict(storage_id="alias",length=64))
        self.denied("ACCESS_DENIED","native.list",dict(storage_id="folder"))

if __name__=="__main__":unittest.main()
