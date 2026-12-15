"""Cross-component Agent workflow via actual CLI, signed owner UI and Linker.
No direct database edits, fixture authorization, or mocked storage.
Candidate-to-text orchestration is explicitly performed by this test client;
it does not represent a new autonomous production endpoint.
"""
import base64,hashlib,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from common import call
from security_wire import canonical
from linker.de_file_wire import CONTRACT
import security_client as auth

ROOT=Path(__file__).resolve().parents[1]
FMT="builtin-local@1.0.0"
class AgentIntegration(unittest.TestCase):
    def test_agent_cli_crud(self):
        self.owner("bootstrap",max_rwxd="1111")
        self.owner("replace",grants=[dict(S="S",F="F",environment_id=self.eid,rwxd="1101",can_create=True)])
        self.session("1101")
        def run(**kw):return self.cli("agent","run","--stdin",body=kw)
        m=run(operation="CREATE",operation_id="start",storage="S",name="F",text="alpha beta")["result"]["manifest"]
        decl=dict(id="topic",revision=1)
        for plugin in ("d","e"):
            self.index(plugin,"declare",dict(operation_id="declare",id="topic",name="Topic",description="Integration topic"))
        for i,op in enumerate(("UPDATE","DELETE")):
            self.owner("adopt",S="S",F="F",V=m["V"],P=m["P"],origin=i+1,start=0,end=5,permission="1101_auto")
            m=self.manifest()
            if not i:
                self.owner("gap",S="S",F="F",V=m["V"],P=m["P"],position=0,permission="0100_auto")
                m=self.manifest()
            span=self.span(m,0,5)
            data=[dict(id="text",element=span)]
            body=dict(key=span,data=data,describe=[dict(target="text",declaration=decl)]) if i else dict(declaration=decl,data=data)
            plugin="e" if i else "d"
            self.index(plugin,"put",dict(operation_id="put",id="entry",body=body))
            query=dict(key=span,mode="EXACT") if i else dict(declaration=decl)
            sel=dict(index=plugin.upper(),query=dict(query,after="",limit=1),entry="entry",item="text")
            read=run(operation="READ",operation_id="read",**sel)
            self.assertEqual(base64.b64decode(read["data"]),b"ALPHA" if i else b"alpha")
            req=dict(sel,operation=op,operation_id="change"+str(i),pin=read["pin"])
            if not i:req["text"]="ALPHA"
            self.cli("agent","run","--stdin",body=dict(req,pin={}),error="VERSION_CONFLICT")
            result=run(**req)
            m=result["result"]["manifest"]
            self.assertEqual(m["size"],5 if i else 10)
            events=self.cli("log","--trace-id",result["trace_id"],"--limit","100")
            self.assertIn("after_revision",json.dumps(events))
            self.assertIn("index.retrieve",json.dumps(events))
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name);self.files=self.base/"allowed";self.files.mkdir()
        env=patch.dict(os.environ,dict(CM_HOME=str(self.base/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot"))
        env.start();self.addCleanup(env.stop)
        self.key=Ed25519PrivateKey.generate()
        pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        self.cli("init","--root",str(self.files),"--owner-policy-public-key",pub,"--index-management","--external-lists","--activity-certificates")
        self.eid=auth.identity(auth.key())[0]

    def cli(self,*args,body=None,error=None):
        p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,
            input=None if body is None else json.dumps(body,ensure_ascii=True),encoding="utf-8",capture_output=True,timeout=120)
        self.assertTrue(p.stdout,(args,p.returncode,p.stderr))
        x=json.loads(p.stdout)
        if error is not None:
            self.assertNotEqual(p.returncode,0,(args,x))
            self.assertEqual(x.get("code"),error,(args,x))
            self.assertNotIn("result",x)
            return x
        self.assertEqual(p.returncode,0,(args,x,p.stderr))
        self.assertEqual(x["status"],"success")
        return x["result"]

    def owner(self,action,**kw):
        d=call("B","ui.descriptor",{})
        p=dict(contract="managed-owner/1",state_id=d["state_id"],expected_policy_version=d["policy_version"],action=action,**kw)
        p["signature"]=self.key.sign(canonical(p)).hex()
        return call("B","managed."+action,p)

    def session(self,rwxd):self.cli("auth","open","--rwxd",rwxd)
    def index(self,plugin,op,body,error=None):
        return self.cli(plugin,"index",op,"--stdin",body=body,error=error)
    def manifest(self):
        return self.owner("inventory",S="S",F="F",after=0,limit=10)["manifest"]
    def point(self,m,offset):
        return dict(S="S",F="F",L=1,W=offset+1,V=m["V"])
    def span(self,m,start,end):
        return dict(kind="coordinate_range",start=self.point(m,start),end=self.point(m,end))
    def payload(self,cmd,data=None):
        out={"command":cmd}
        if data is not None:
            cmd["data_ref"]=dict(id="payload",encoding="utf8",bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
            out["data"]=base64.b64encode(data).decode("ascii")
        return out
    def command(self,m,op,oid,start,end,data=None):
        return self.payload(dict(contract_version="abc-command/2",operation_id=oid,operation=op,
            target=self.span(m,start,end),location_code="00",coordinate_version="byte-gap/1",
            binding_token="managed-byte@1.0.0",expected_current_revision=m["V"],expected_iteration=m["I"]),data)
    def abc(self,body,error=None):
        normalized=self.cli("a","normalize","--stdin",body=body)
        self.assertFalse(normalized["commit_authorized"])
        return self.cli("abc","execute","--stdin",body=normalized["request"],error=error)
    def calibrate(self,span,error=None):
        a,b=span["start"],span["end"]
        self.assertEqual((a["S"],a["F"],a["V"],a["L"]),(b["S"],b["F"],b["V"],b["L"]))
        return self.cli("c","calibrate","--storage",a["S"],"--resource",a["F"],"--expected-revision",a["V"],
            "--start",str(int(a["W"])-1),"--end",str(int(b["W"])-1),error=error)
    def retrieve(self,entry,oid):
        self.assertFalse(entry["actionable"])
        self.assertEqual(entry["target_identity"],"NOT_VERIFIED")
        span=entry["body"]["data"][0]["element"]
        cal=self.calibrate(span)
        self.assertTrue(cal["range_verified"])
        self.assertFalse(cal["mutation_authorized"])
        a,b=span["start"],span["end"]
        result=self.abc(self.command(cal,"READ",oid,int(a["W"])-1,int(b["W"])-1))
        return base64.b64decode(result["data"],validate=True)

    def test_source_projection_multiple_pages(self):
        # Projection-scale fixture only; separate test_agent_workflow exercises
        # the actual signed Linker/HTTP/FG boundary.
        from maincore import de_browser
        from common import Fault
        from linker.de_index_wire import validate
        for plugin in ("D","E"):
            with self.subTest(plugin=plugin):
                k=(plugin,"agent")
                stamp="a"*64
                rows=[("topic",1,"Topic","Definition",None,None)]
                sources=[(str(i),str(i),1,{}) for i in range(205)]
                p=dict(view="detail",snapshot_id=stamp+"."+"b"*64,id="topic",version="1")
                with patch.object(de_browser,"state",return_value=(stamp,rows,{})), \
                     patch.object(de_browser,"sources",side_effect=lambda *args:iter(sources)):
                    seen=[]
                    for cursor,size,next_cursor in [(None,100,"100"),("100",100,"200"),("200",5,None)]:
                        q=dict(p) if cursor is None else dict(p,source_cursor=cursor)
                        result=de_browser.read(None,k,1,validate(plugin,"declarations",q))
                        self.assertEqual(len(result["sources"]),size)
                        self.assertEqual(result["next_source_cursor"],next_cursor)
                        for item in result["sources"]:
                            self.assertEqual(set(item),{"source_id","status","version"})
                            seen.append(item["source_id"])
                    self.assertEqual(seen,[str(i) for i in range(205)])
                    with self.assertRaises(Fault):
                        de_browser.read(None,k,1,dict(p,source_cursor="206"))
                    with self.assertRaises(Fault):
                        de_browser.read(None,k,1,dict(p,snapshot_id="c"*129))
                for cursor in ("-1","01","1000000","１２"):
                    with self.assertRaises(Fault):
                        validate(plugin,"declarations",dict(p,source_cursor=cursor))

    def test_agent_workflow(self):
        # Discover public commands before use. Owner alone configures authority.
        for cmd,owner in [(("a","normalize"),"A"),(("b",),"B"),(("c","calibrate"),"C"),(("d","index","query"),"D"),(("e","index","query"),"E"),(("f","function","bind"),"F"),(("g","space","mount"),"G")]:
            if owner=="B":
                self.assertEqual(self.cli("help","component","B")["id"],"B")
            else:self.assertEqual(self.cli("help","describe",*cmd)["owner"],owner)
        self.owner("bootstrap",max_rwxd="1111")
        self.owner("replace",grants=[dict(S="S",F="F",environment_id=self.eid,rwxd="1101",can_create=True)])
        self.session("1111")
        data=b"alpha beta gamma"
        create=self.payload(dict(contract_version="abc-command/2",operation_id="create",operation="CREATE",
            target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",
            coordinate_version="byte-gap/fixture",binding_token="binary/fixture"),data)
        m=self.abc(create)["manifest"]
        span=self.span(m,0,5)
        self.calibrate(span,error="ACCESS_DENIED")
        self.owner("adopt",S="S",F="F",V=m["V"],P=m["P"],origin=1,start=0,end=len(data),permission="1101_auto")
        m=self.manifest();span=self.span(m,0,5)
        declaration=dict(id="topic",revision=1)
        items=[dict(id="text",element=span)]
        tag=dict(declaration=declaration,data=items)
        grammar=dict(key=span,data=items,describe=[dict(target="text",declaration=declaration)])
        # G mount and F binding: actual external List read, without a source grant.
        for plugin,kind,body in (("d","tag",tag),("e","grammar",grammar)):
            path=self.files/(kind+".json")
            path.write_text(json.dumps(dict(contract=CONTRACT,kind=kind,items=[dict(id="entry",body=body)])),encoding="utf-8")
            self.cli("g","space","mount","--id",kind,"--source",str(path))
        self.cli("f","function","bind","--format",FMT,"--function","utf8@1.0.0","--coordinate-version","unicode-codepoint/1")
        for plugin,kind in (("d","tag"),("e","grammar")):
            inspected=self.cli(plugin,"list","inspect","--id",kind,"--format",FMT)
            self.assertEqual(inspected["document"]["kind"],kind)
            self.assertFalse(inspected["actionable"])
            self.index(plugin,"declare",dict(operation_id="declare",id="topic",name="Topic",description="Integration topic"))
            self.index(plugin,"put",dict(operation_id="put",id="entry",body=inspected["document"]["items"][0]["body"]))
        dq=dict(declaration=declaration,after="",limit=10)
        eq=dict(key=span,mode="EXACT",after="",limit=10)
        self.session("1000")
        d=self.index("d","query",dq)["items"][0];e=self.index("e","query",eq)["items"][0]
        self.assertEqual(self.retrieve(d,"tag-read"),b"alpha")
        self.assertEqual(self.retrieve(e,"grammar-read"),b"alpha")
        for plugin,q in (("d",dq),("e",eq)):
            result=self.index(plugin,"retrieve",dict(q,limit=4))
            self.assertEqual(result["bytes"],5)
            self.assertEqual(base64.b64decode(result["items"][0]["data"][0]["data"]),b"alpha")
            self.assertEqual(result["items"][0]["target_authorization"],"READ_VERIFIED")
            self.assertFalse(result["mutation_authorized"])
            self.assertIn("request_example",self.cli("help","examples",plugin,"index","retrieve"))
            # Real list -> opaque handle -> verified FG preview. Browsing must not count as retrieval.
            from plugins.HTTPGateway.runtime import create_server
            import urllib.parse, http.client, threading
            server,bootstrap=create_server(0)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
            def web(path,args=None,body=None,status=200):
                conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=15)
                conn.request("POST" if body else "GET","/api/v1/"+path+("?"+urllib.parse.urlencode(args) if args else ""),body,headers)
                response=conn.getresponse()
                payload=json.loads(response.read());conn.close()
                self.assertEqual(response.status,status,payload)
                if body:
                    cookie=response.getheader("Set-Cookie")
                    self.assertIn("HttpOnly",cookie)
                    self.assertIn("SameSite=Strict",cookie)
                    headers["Cookie"]=cookie.split(";")[0]
                return payload.get("data")
            proof=web("session/bootstrap",body=json.dumps(dict(bootstrap=bootstrap)))
            web("status",status=403)
            headers["X-CM-CSRF"]=proof["csrf"]
            kind="tag" if plugin=="d" else "grammar"
            args=dict(schema="ui-list-page/1",limit=25,sort="count-desc",time_type="retrieved",start="2000-01-01T00:00:00Z")
            page=web(kind+"s",args)
            self.assertEqual(page["total_retrieval_count"],"1")
            item=page["items"][0]
            self.assertEqual(item["range_retrieval_count"],1)
            ctx=dict(kind=kind,snapshot_id=page["snapshot_id"],id=item["id"],version=item["version"])
            detail=web("lists/detail",ctx)
            self.assertIsNone(detail["next_source_cursor"])
            self.assertEqual(web("lists/detail",dict(ctx,source_cursor="0")),detail)
            web("lists/detail",dict(ctx,source_cursor="2"),status=400)
            web("lists/detail",dict(ctx,source_cursor="01"),status=400)
            source=detail["sources"][0]
            self.assertNotIn("path",source)
            params=dict(ctx,source_id=source["source_id"],source_version=source["version"])
            self.assertEqual(web("lists/source",params)["text"],"alpha")
            web("lists/source",dict(params,source_version=2),status=409)
            self.assertEqual(web(kind+"s",args),page)
        self.assertEqual(len(self.index("e","query",dict(eq,key=dict(kind="coordinate",point=self.point(m,1)),mode="CONTAINS"))["items"]),1)
        self.assertEqual(len(self.index("e","query",dict(eq,key=self.span(m,0,10),mode="WITHIN"))["items"]),1)
        self.assertEqual(len(self.index("e","query",dict(eq,key=self.span(m,3,7),mode="OVERLAP"))["items"]),1)
        self.assertEqual(self.index("e","query",dict(eq,key=self.span(m,5,8),mode="OVERLAP"))["items"],[])
        self.index("d","delete",dict(operation_id="readonly-delete",id="entry",expected_generation=1),error="ACCESS_DENIED")
        self.abc(self.command(m,"DELETE","readonly-text-delete",0,1),error="ACCESS_DENIED")
        # Text mutation invalidates old candidates; no implicit rebinding.
        self.session("1101")
        self.owner("gap",S="S",F="F",V=m["V"],P=m["P"],position=0,permission="0100_auto")
        m=self.manifest()
        new=self.abc(self.command(m,"UPDATE","replace-text",0,5,b"ALPHA"))["manifest"]
        self.assertNotEqual(new["V"],m["V"])
        failure=self.calibrate(span,error="VERSION_CONFLICT")
        for plugin,q in (("d",dq),("e",eq)):
            err=self.index(plugin,"retrieve",dict(q,limit=4),error="VERSION_CONFLICT")
            self.assertEqual(err["error"]["location"]["component"],"C")
        self.assertEqual(self.cli("help","explain","VERSION_CONFLICT")["http_status"],409)
        self.abc(self.command(m,"READ","stale-read",0,5),error="VERSION_CONFLICT")
        # New external origin does not inherit old read authority.
        newspan=self.span(new,0,5)
        self.calibrate(newspan,error="ACCESS_DENIED")
        self.owner("adopt",S="S",F="F",V=new["V"],P=new["P"],origin=2,start=0,end=5,permission="1101_auto")
        new=self.manifest();newspan=self.span(new,0,5)
        data2=[dict(id="text",element=newspan)]
        self.index("d","update",dict(operation_id="refresh",id="entry",expected_generation=1,body=dict(declaration=declaration,data=data2)))
        self.index("e","update",dict(operation_id="refresh",id="entry",expected_generation=1,body=dict(key=newspan,data=data2,describe=[dict(target="text",declaration=declaration)])))
        self.assertEqual(self.index("e","query",eq)["items"],[])
        self.assertEqual(self.retrieve(self.index("d","query",dq)["items"][0],"fresh-tag-read"),b"ALPHA")
        self.assertEqual(self.retrieve(self.index("e","query",dict(eq,key=newspan))["items"][0],"fresh-grammar-read"),b"ALPHA")
        # Revocation after successful calibration must block independent READ.
        self.calibrate(newspan)
        self.owner("replace",grants=[])
        self.abc(self.command(new,"READ","old-session",0,5),error="POLICY_CHANGED")
        self.session("1000")
        self.assertEqual(len(self.index("d","query",dq)["items"]),1)
        self.assertEqual(len(self.index("e","query",dict(eq,key=newspan))["items"]),1)
        self.calibrate(newspan,error="ACCESS_DENIED")
        self.index("d","retrieve",dict(dq,limit=4),error="ACCESS_DENIED")
        self.index("e","retrieve",dict(eq,key=newspan,limit=4),error="ACCESS_DENIED")
        self.abc(self.command(new,"READ","revoked-resource",0,5),error="ACCESS_DENIED")
        # Index metadata remains private to the authenticated environment,
        # but its presence is never an authorization for referenced content.
        self.cli("auth","revoke")
        self.index("d","query",dq,error="SESSION_REVOKED")
        self.index("e","query",dict(eq,key=newspan),error="SESSION_REVOKED")
        trace=failure["error"]["trace_id"]
        self.assertTrue(trace)
        logs=self.cli("log","--trace-id",trace,"--limit","20")["events"]
        self.assertTrue(any(x.get("plugin")=="C" and x.get("code")=="VERSION_CONFLICT" for x in logs))
        self.assertNotIn(base64.b64encode(data).decode("ascii"),json.dumps(logs))

if __name__=="__main__":unittest.main()
