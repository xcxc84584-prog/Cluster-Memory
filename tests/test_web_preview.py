"""Trusted-local acceptance. Uses fresh state and loopback, no external credentials."""
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from unittest.mock import patch
from common import call, ROOT
from plugins.HTTPGateway.runtime import create_server
from portable.package import bundle,verify
import security_client as auth

class Preview(unittest.TestCase):
    def setUp(self):
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.base=Path(root.name)
        env=patch.dict(os.environ,CM_HOME=str(self.base/"測試 state"),CM_TRANSPORT="oneshot",CM_WEB_MOUNT_ADMIN="0")
        env.start()
        self.addCleanup(env.stop)

    def gateway(self,diagnostic=False):
        call("MainCore","init",{"roots":[],"hosts":[],"diagnostic":diagnostic})
        auth.enroll()
        auth.open_session("1000")
        server,key=create_server(0)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server=server
        self.headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
        return key

    def ask(self,path,body=None,extra=None):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=15)
        conn.request("POST" if body is not None else "GET","/api/v1/"+path,body,{**self.headers,**(extra or {})})
        response=conn.getresponse()
        data=response.read()
        conn.close()
        return response.status,response.getheader("Set-Cookie"),data

    def login(self,key):
        return self.ask("session/bootstrap",json.dumps({"bootstrap":key}))

    def test_admission_and_stream(self):
        key=self.gateway(diagnostic=True)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results=list(pool.map(self.login,[key]*8))
        self.assertEqual(sorted(x[0] for x in results),[200]+[403]*7)
        _,cookie,body=next(x for x in results if x[0]==200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        for hdr in [{"Host":"bad.invalid"},{"Origin":"null"},{"X-CM-CSRF":"bad"}]:
            self.assertEqual(self.ask("status",extra=hdr)[0],403)
        self.assertEqual(self.ask("owner/commit","{}")[0],501)
        self.assertEqual(self.ask("owner/descriptor")[0],200)
        code,_,data=self.ask("init")
        self.assertEqual(code,200,data)
        self.assertEqual(json.loads(data)["data"]["events"][-1]["type"],"ready")
        caps=json.loads(self.ask("capabilities")[2])["data"]
        self.assertTrue(caps["runtime_ready"])
        self.assertFalse(caps["capabilities"]["tags.list"]["available"])
        self.assertFalse(caps["capabilities"]["owner.commit"]["available"])
        self.assertEqual(self.ask("events",extra={"Last-Event-ID":"bad"})[0],400)
        self.assertIn(b"event: reset",self.ask("events",extra={"Last-Event-ID":"999999999"})[2])
        self.assertNotIn(b"principal",self.ask("status")[2])
        self.assertNotIn(b"session_id",self.ask("agents")[2])
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            requests=list(pool.map(lambda _:self.ask("metrics")[0],range(16)))
        self.assertEqual(requests,[200]*16)
        status,_,body=self.ask("metrics")
        self.assertEqual(status,200)
        metrics=json.loads(body)["data"]
        self.assertGreaterEqual(metrics["completed_api_requests"],16)
        self.assertGreater(metrics["failed_api_requests"],0)
        self.assertLessEqual(metrics["latency_samples"],1024)
        self.assertLessEqual(metrics["p50_ms"],metrics["p95_ms"])
        self.assertLessEqual(metrics["p95_ms"],metrics["p99_ms"])
        status,_,body=self.ask("dfcs/stats")
        self.assertEqual(status,200,body)
        dfcs=json.loads(body)["data"]
        self.assertEqual(dfcs["scope"],"current_session")
        self.assertEqual(len(dfcs["pools"]),16)
        self.assertFalse(dfcs["pools"][0]["accessible"])
        self.assertNotIn("certificate",dfcs)
        self.assertNotIn("tecc",dfcs)
        self.assertNotIn("session_id",dfcs)
        self.assertEqual(self.ask("session/revoke","")[0],200)
        self.assertEqual(self.ask("metrics")[0],403)
        self.assertEqual(self.ask("dfcs/stats")[0],403)

    def test_external_list_cookie_page_detail_and_stale_source(self):
        from urllib.parse import urlencode
        from linker.de_file_wire import CONTRACT
        root=self.base/"docs";root.mkdir()
        path=root/"tag.json"
        element=dict(kind="coordinate",point=dict(S="target",F="text",L=1,W=1,V="a"*64))
        rows=[dict(id=f"item-{i:02}",body=dict(declaration=dict(id="TOPIC",revision=1),
              data=[dict(id="d",element=element)])) for i in range(26)]
        doc=dict(contract=CONTRACT,kind="tag",items=rows)
        path.write_text(json.dumps(doc),encoding="utf8")
        call("MainCore","init",dict(roots=[str(root)],hosts=[],diagnostic=True,external_lists_enabled=True))
        auth.enroll();auth.open_session("1110")
        session=auth.session()
        call("G","space.mount",dict(storage_id="ext-tag",source=str(path)),session=session)
        fmt="builtin-local@1.0.0"
        call("F","function.bind",dict(format_ref=fmt,function_id="utf8@1.0.0",coordinate_version="unicode-codepoint/1"),session=session)
        server,key=create_server(0);threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown);self.server=server
        self.headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
        query=dict(kind="tag",view="page",storage_id="ext-tag",resource="",format_ref=fmt)
        def get(p,headers=None):return self.ask("lists/external?"+urlencode(p),extra=headers)
        self.assertIn(get(query)[0],(401,403))
        code,cookie,body=self.login(key);self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        code,_,body=get(query);self.assertEqual(code,200,body)
        page=json.loads(body)["data"]
        self.assertEqual(page["total"],26);self.assertEqual(len(page["items"]),25)
        self.assertIsNone(page["retrieval_count"])
        self.assertFalse(page["mutation_authorized"])
        self.assertEqual(page["items"][0]["target_status"],"NOT_VERIFIED")
        self.assertNotIn("agent_id",page["items"][0])
        pins=dict(expected_sha256=page["source"]["sha256"],expected_binding=page["binding"]["binding_token"])
        code,_,body=get(dict(query,**pins,cursor=page["next_cursor"]));self.assertEqual(code,200,body)
        self.assertEqual(json.loads(body)["data"]["items"][0]["id"],"item-25")
        code,_,body=get(dict(query,**pins,view="detail",instance_id="item-00"));self.assertEqual(code,200,body)
        self.assertEqual(json.loads(body)["data"]["items"][0]["element"],element)
        self.assertEqual(get(dict(query,cursor="25"))[0],400)
        self.assertEqual(get(dict(query,operation="native.patch"))[0],400)
        self.assertEqual(get(dict(query,view="reindex"))[0],400)
        self.assertEqual(get(query,{"X-CM-CSRF":"wrong"})[0],403)
        doc["items"].pop()
        path.write_text(json.dumps(doc),encoding="utf8")
        self.assertEqual(get(dict(query,**pins,cursor="25"))[0],409)
        self.assertEqual(get(dict(query,**pins,view="detail",instance_id="item-00"))[0],409)
        code,_,body=get(query);self.assertEqual(code,200,body)
        self.assertEqual(json.loads(body)["data"]["total"],25)
        self.assertEqual(self.ask("lists/external","{}")[0],404)

    def test_dfcs_requires_explicit_diagnostic_authority(self):
        key=self.gateway()
        code,cookie,body=self.login(key)
        self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        self.assertEqual(self.ask("dfcs/stats")[0],403)

    def test_replacement_session_cannot_be_revoked_by_stale_request(self):
        from email.message import Message
        from plugins.HTTPGateway.tasks.HG_T001 import Session
        from common import Fault
        s=Session()
        first=s.exchange(s.bootstrap)["token"]
        old=Message()
        old["Authorization"]="Bearer "+first
        s.VU(old)
        second=s.exchange(s.issue())["token"]
        new=Message()
        new["Authorization"]="Bearer "+second
        with self.assertRaises(Fault):
            s.revoke(old)
        s.VU(new)
        s.revoke(new)
        with self.assertRaises(Fault):
            s.VU(new)

    def test_duplicate_bootstrap_keys_and_safe_error_guidance(self):
        key=self.gateway()
        duplicate='{"bootstrap":"'+key+'","bootstrap":"'+key+'"}'
        status,_,data=self.ask("session/bootstrap",duplicate)
        self.assertEqual(status,400)
        error=json.loads(data)["error"]
        self.assertEqual(error["code"],"INVALID_ARGUMENT")
        self.assertIn("remediation",error)
        self.assertIn("cause",error)
        self.assertNotIn(key,data.decode())
        self.assertEqual(self.login(key)[0],200)

    def test_metrics_window_is_bounded(self):
        from plugins.HTTPGateway.tasks.HG_T001 import GatewayServer
        from http.server import BaseHTTPRequestHandler
        with GatewayServer(("127.0.0.1",0),BaseHTTPRequestHandler) as server:
            self.assertIsNone(server.metrics()["p99_ms"])
            for i in range(1500):
                server.observe(503 if i%10==0 else 200,float(i))
            m=server.metrics()
            self.assertEqual(m["latency_samples"],1024)
            self.assertEqual(m["completed_api_requests"],1500)
            self.assertEqual(m["failed_api_requests"],150)
            self.assertEqual(m["api_error_rate"],0.1)
            self.assertEqual(m["p50_ms"],987)
            self.assertEqual(m["p95_ms"],1448)
            self.assertEqual(m["p99_ms"],1489)

    def test_mutation_surface_remains_disabled_and_no_policy_change(self):
        key=self.gateway()
        code,cookie,body=self.login(key)
        self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        before=call("B","ui.descriptor",{})
        routes=json.loads((ROOT/"plugins/HTTPGateway/route_manifest.json").read_text("utf-8"))
        writes=[route.split(" ",1)[1].removeprefix("/api/v1/") for route in routes if route.startswith("POST ")]
        self.assertGreaterEqual(len(writes),8)
        for route in writes:
            with self.subTest(route=route):
                self.assertEqual(self.ask(route,"{}")[0],501)
                self.assertEqual(self.ask(route,"{}",extra={"X-CM-CSRF":"invalid"})[0],403)
        self.assertEqual(call("B","ui.descriptor",{}),before)
        for route in ("unknown","metrics?target=MainCore&operation=init","dfcs/stats?session_id=other"):
            with self.subTest(route=route):
                self.assertIn(self.ask(route)[0],(400,404))
        self.assertEqual(self.ask("metrics",extra={"Sec-Fetch-Site":"cross-site"})[0],403)
        self.assertEqual(self.ask("metrics",extra={"Origin":"http://localhost:8000"})[0],403)
        self.assertEqual(self.ask("metrics")[0],200)

    def test_revocation_during_inflight_core_read(self):
        # Actual HTTP and MainCore read, with a deterministic test-only pause
        # at the return boundary; not an OS-isolation test.
        call("MainCore","init",{"roots":[],"hosts":[]})
        auth.enroll()
        auth.open_session("1000")
        started=threading.Event()
        resume=threading.Event()
        armed=threading.Event()
        def reader(target,op,payload,*args,**kw):
            result=call(target,op,payload,*args,**kw)
            if armed.is_set() and target=="MainCore" and op=="status":
                started.set()
                if not resume.wait(8):raise RuntimeError("Test barrier timeout")
            return result
        server,key=create_server(0,reader=reader)
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server=server
        self.headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
        code,cookie,body=self.login(key)
        self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        armed.set()
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            pending=pool.submit(self.ask,"status")
            try:
                self.assertTrue(started.wait(5))
                self.assertEqual(self.ask("session/revoke","")[0],200)
            finally:resume.set()
            code,_,body=pending.result(timeout=10)
        self.assertEqual(code,403)
        self.assertNotIn("data",json.loads(body))
        self.assertEqual(self.ask("status")[0],403)

    def test_sse_slot_pressure_preserves_metrics_admission(self):
        # Hold four real SSE requests at their authorized core-read return
        # boundary. This tests admission isolation, not slow TCP receivers.
        call("MainCore","init",{"roots":[],"hosts":[]})
        auth.enroll()
        auth.open_session("1000")
        entered=threading.Event()
        release=threading.Event()
        lock=threading.Lock()
        count=0
        def reader(target,op,payload,*args,**kw):
            nonlocal count
            result=call(target,op,payload,*args,**kw)
            if target=="MainCore" and op=="log.browse" and payload=={"head":"1"}:
                with lock:
                    count+=1
                    if count>=4:entered.set()
                if not release.wait(12):raise RuntimeError("Test barrier timeout")
            return result
        server,key=create_server(0,reader=reader)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server=server
        self.headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
        code,cookie,body=self.login(key)
        self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        def stream(_):
            return self.ask("events",extra={"Last-Event-ID":"999999999"})
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            pending=[pool.submit(stream,i) for i in range(4)]
            try:
                self.assertTrue(entered.wait(8))
                self.assertEqual(stream(5)[0],429)
                self.assertEqual(self.ask("metrics")[0],200)
            finally:release.set()
            for future in pending:
                code,_,body=future.result(timeout=15)
                self.assertEqual(code,200)
                self.assertIn(b"event: reset",body)
        self.assertEqual(stream(6)[0],200)

    def test_mount_ui_and_cli_share_real_registry(self):
        allowed=self.base/"allowed"
        allowed.mkdir()
        source=allowed/"測試 text.txt"
        source.write_bytes(b"unchanged")
        outside=self.base/"outside.txt"
        outside.write_bytes(b"private")
        call("MainCore","init",{"roots":[str(allowed)],"hosts":[],"diagnostic":True})
        auth.enroll()
        auth.open_session("1110")
        with patch.dict(os.environ,CM_WEB_MOUNT_ADMIN="1"):
            server,key=create_server(0)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server=server
        self.headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
        code,cookie,body=self.login(key)
        self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        before=call("B","ui.descriptor",{})
        def post(action,p,expected):
            code,_,raw=self.ask("spaces/"+action,json.dumps(p))
            self.assertEqual(code,expected,raw)
            self.assertNotIn(str(source).encode("utf-8"),raw)
            return json.loads(raw)
        def cli(*args):
            p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,
                             encoding="utf-8",capture_output=True,timeout=90)
            self.assertEqual(p.returncode,0,p.stdout)
            return json.loads(p.stdout)["result"]
        caps=json.loads(self.ask("capabilities")[2])["data"]["capabilities"]
        self.assertTrue(caps["spaces.mount"]["available"])
        payload=dict(storage_id="web-file",source=str(source))
        self.assertEqual(self.ask("spaces/mount",json.dumps(payload),extra={"X-CM-CSRF":"invalid"})[0],403)
        post("mount",dict(payload,mode="read-write"),400)
        post("mount",dict(payload,source="https://example.invalid/"),400)
        post("mount",dict(payload,source=str(outside)),403)
        post("mount",dict(payload,kind="folder"),400)
        self.assertEqual(post("mount",payload,200)["data"]["mode"],"read-only")
        self.assertEqual(post("mount",payload,409)["code"],"SPACE_EXISTS")
        self.assertEqual(cli("g","space","list")["spaces"][0]["storage_id"],"web-file")
        cli("g","space","mount","--id","cli-file","--source",str(source))
        spaces=json.loads(self.ask("spaces")[2])["data"]["spaces"]
        self.assertEqual([x["storage_id"] for x in spaces],["cli-file","web-file"])
        self.assertTrue(all("source" not in x for x in spaces))
        tree=json.loads(self.ask("spaces/tree")[2])["data"]
        self.assertEqual(len(tree["registrations"]),2)
        entries=[dict(storage_id=x["storage_id"],snapshot=x["snapshot"]) for x in tree["registrations"]]
        stale=[dict(x) for x in entries];stale[1]["snapshot"]="0"*64
        post("unmount",dict(entries=stale),409)
        self.assertEqual(len(cli("g","space","list")["spaces"]),2)
        self.assertFalse(post("unmount",dict(entries=entries),200)["data"]["source_deleted"])
        self.assertEqual(json.loads(self.ask("spaces")[2])["data"]["spaces"],[])
        self.assertEqual(source.read_bytes(),b"unchanged")
        self.assertEqual(outside.read_bytes(),b"private")
        folder=allowed/"folder"
        folder.mkdir()
        (folder/"nested.txt").write_bytes(b"original")
        post("mount",dict(storage_id="folder",source=str(folder),kind="folder"),200)
        code,_,raw=self.ask("spaces/children?storage_id=folder&directory=")
        self.assertEqual(code,200,raw)
        self.assertEqual(json.loads(raw)["data"]["items"],[{"name":"nested.txt","kind":"file"}])
        self.assertEqual(self.ask("spaces/children?storage_id=folder&directory=..")[0],400)
        self.assertEqual(call("B","ui.descriptor",{}),before)
        self.assertEqual(self.ask("owner/commit","{}")[0],501)
        auth.revoke()
        post("mount",payload,403)
        self.assertEqual(source.read_bytes(),b"unchanged")

    def test_supervisor_owner_mount_keeps_read_session_and_exact_scope(self):
        from common import Fault, request
        from security_wire import mac
        from plugins.G.__main__ import dispatch
        from plugins.G import owner_storage
        source=self.base/"approved"
        source.mkdir()
        (source/"file.txt").write_text("owner-reviewed text",encoding="utf8")
        outside=self.base/"outside.txt"
        outside.write_text("private",encoding="utf8")
        call("MainCore","init",dict(roots=[],hosts=[],diagnostic=True))
        auth.enroll();auth.open_session("1000")
        original=auth.session()
        def reader(target,operation,payload,trace=None,session=None):
            if target=="G" and operation in owner_storage.OPS:
                r=request(target,operation,payload,trace)
                sid=session["session_id"]
                r["auth"]=dict(session_id=sid,tag=mac(session["secret"],dict(session_id=sid,request=r)))
                return dispatch(r)
            return call(target,operation,payload,trace=trace,session=session)
        server,key=create_server(0,reader=reader,owner_review=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        self.server=server
        self.headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
        code,cookie,body=self.login(key)
        self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        caps=json.loads(self.ask("capabilities")[2])["data"]["capabilities"]
        self.assertTrue(caps["spaces.mount"]["available"])
        mount=dict(storage_id="owner-test",source=str(source),kind="folder")
        with patch.object(owner_storage,"confirm",side_effect=Fault("APPROVAL_REQUIRED","declined")) as confirm:
            self.assertEqual(self.ask("spaces/mount",json.dumps(mount),extra={"X-CM-CSRF":"wrong"})[0],403)
            confirm.assert_not_called()
            self.assertEqual(self.ask("spaces/mount",json.dumps(mount))[0],403)
            confirm.assert_called_once()
        self.assertEqual(call("G","space.list",{},session=original)["spaces"],[])
        with patch.object(owner_storage,"confirm") as confirm:
            self.assertEqual(self.ask("spaces/mount",json.dumps(mount))[0],200)
            confirm.assert_called_once()
        self.assertEqual(auth.session(),original)
        self.assertEqual(auth.status()["rwxd"],"1000")
        self.assertEqual(call("MainCore","policy.get",{})["roots"],[])
        with self.assertRaises(Fault):
            call("G","space.mount",dict(storage_id="agent",source=str(outside)),session=original)
        self.assertEqual(self.ask("spaces/children?storage_id=owner-test&directory=")[0],200)
        self.assertEqual(self.ask("spaces/children?storage_id=owner-test&directory=..")[0],400)
        raw=call("G","native.read",dict(storage_id="owner-test",resource="file.txt"),session=original)
        self.assertTrue(raw)
        with self.assertRaises(Fault):
            call("G","native.read",dict(storage_id="owner-test",resource="../outside.txt"),session=original)
        tree=json.loads(self.ask("spaces/tree")[2])["data"]["registrations"]
        self.assertEqual(len(tree),1)
        entries=[dict(storage_id=tree[0]["storage_id"],snapshot=tree[0]["snapshot"])]
        with patch.object(owner_storage,"confirm"):
            result=self.ask("spaces/unmount",json.dumps(dict(entries=entries)))
        self.assertEqual(result[0],200,result[2])
        self.assertTrue((source/"file.txt").exists())
        self.assertEqual(call("G","space.list",{},session=original)["spaces"],[])

    def test_owner_retrieval_setup_preserves_policy_and_invalidates_old_session(self):
        from common import Fault, request
        from maincore.__main__ import dispatch
        from maincore import local_owner_features
        call("MainCore","init",dict(roots=[],hosts=[]))
        auth.enroll();auth.open_session("1000")
        previous=auth.session()
        r=request("MainCore","owner.retrieval.enable",{})
        with patch.object(local_owner_features,"confirm",side_effect=Fault("APPROVAL_REQUIRED","denied")):
            with self.assertRaises(Fault):dispatch(r)
        self.assertEqual(call("MainCore","policy.get",{})["policy_version"],1)
        with patch.object(local_owner_features,"confirm") as confirm:
            result=dispatch(r)
            confirm.assert_called_once()
        self.assertTrue(result["sessions_invalidated"])
        self.assertEqual(auth.session(),previous)
        self.assertEqual(call("MainCore","policy.get",{})["roots"],[])
        self.assertEqual(call("MainCore","policy.get",{})["max_rwxd"],"1110")
        with self.assertRaises(Fault):auth.status()
        auth.open_session("1000")
        self.assertEqual(auth.status()["rwxd"],"1000")
        self.assertTrue(all(call("MainCore","policy.get",{})[f] for f in local_owner_features.FEATURES))

    @unittest.skipUnless(os.name=="nt","External C/F coordinate retrieval requires Windows")
    def test_owner_mount_real_source_tag_grammar_coordinates(self):
        import base64
        from common import request
        from security_wire import mac
        from maincore.__main__ import dispatch as authority
        from maincore import local_owner_features
        from plugins.G import owner_storage
        from plugins.G.__main__ import dispatch as storage
        from linker.de_file_wire import CONTRACT
        from linker.external_list_client import execute
        call("MainCore","init",dict(roots=[],hosts=[]))
        auth.enroll();auth.open_session("1000")
        with patch.object(local_owner_features,"confirm"):
            authority(request("MainCore","owner.retrieval.enable",{}))
        auth.open_session("1000")
        index_dir=self.base/"index-files";index_dir.mkdir()
        fmt="builtin-local@1.0.0";cv="unicode-codepoint/1"
        def mount(identifier,path):
            payload=dict(storage_id=identifier,source=str(path.resolve()),format=fmt,mode="read-only",expected_kind="directory")
            r=request("G","space.owner.mount",payload)
            session=auth.session();sid=session["session_id"]
            r["auth"]=dict(session_id=sid,tag=mac(session["secret"],dict(session_id=sid,request=r)))
            with patch.object(owner_storage,"confirm"):storage(r)
        mount("app",ROOT)
        mount("indices",index_dir)
        self.assertEqual(auth.status()["rwxd"],"1000")
        # Explicit write session only inside this fresh isolated test state,
        # not a change by mounting. Return to R before actual retrieval.
        auth.open_session("1110")
        bind=call("F","function.bind",dict(format_ref=fmt,function_id="utf8@1.0.0",coordinate_version=cv),session=auth.session())
        for plugin in ("D","E"):
            call(plugin,"index.declare",dict(operation_id="declare",id="Source",name="Source",description="App source"),session=auth.session())
        auth.open_session("1000")
        token=bind["binding_token"];target=dict(storage_id="app",resource="common.py")
        def locate(address):
            return call("C","locate.calculate",dict(target,format_ref=fmt,coordinate_version=cv,binding_token=token,address=address),session=auth.session())["coordinate"]
        span=dict(kind="coordinate_range",start=locate(0),end=locate(10))
        self.assertEqual(set(span["start"]),{"S","F","L","W","V"})
        version=call("G","native.revision",target,session=auth.session())
        declaration=dict(id="Source",revision=1)
        for plugin,kind in (("D","tag"),("E","grammar")):
            body=dict(data=[dict(id="text",element=span)])
            if plugin=="D":body["declaration"]=declaration
            else:body.update(key=span,describe=[dict(target="text",declaration=declaration)])
            filename=kind+".json"
            (index_dir/filename).write_text(json.dumps(dict(contract=CONTRACT,kind=kind,items=[dict(id="entry",body=body)])),encoding="utf8")
            scope=dict(storage_id="indices",resource=filename,format_ref=fmt)
            query=execute(plugin,"query",dict(scope,key=declaration if plugin=="D" else span,mode="EXACT",after="",limit=1),auth.session())
            self.assertEqual(query["items"][0]["id"],"entry")
            params=dict(scope,expected_sha256=query["source"]["sha256"],expected_binding=token,
                instance_id="entry",data_id="text",target_id="app",target_resource="common.py",
                target_format=fmt,target_binding=token,coordinate_version=cv,target_revision=version["revision"],target_sha256=version["sha256"])
            result=execute(plugin,"retrieve",params,auth.session())
            self.assertEqual(base64.b64decode(result["data"]),(ROOT/"common.py").read_bytes()[:10])
            self.assertFalse(result["mutation_authorized"])
        self.assertEqual(auth.status()["rwxd"],"1000")

    def test_opt_in_does_not_grant_write(self):
        with patch.dict(os.environ,CM_WEB_MOUNT_ADMIN="1"):
            key=self.gateway()
        code,cookie,body=self.login(key)
        self.assertEqual(code,200)
        self.headers.update({"Cookie":cookie.split(";")[0],"X-CM-CSRF":json.loads(body)["data"]["csrf"]})
        caps=json.loads(self.ask("capabilities")[2])["data"]["capabilities"]
        self.assertFalse(caps["spaces.mount"]["available"])
        self.assertEqual(self.ask("spaces/mount",json.dumps(dict(storage_id="denied",source=str(self.base))))[0],403)

    def test_lifecycle(self):
        def cli(*args):
            out=subprocess.check_output([sys.executable,str(ROOT/"cm.py"),*args],cwd=self.base,timeout=40)
            return json.loads(out)["result"]
        try:
            first=cli("start")
            self.assertIsNone(first["port"])
            self.assertEqual(first,cli("start"))
            pub=auth.identity(auth.key())[0]
            self.assertNotEqual(first["run"],cli("restart")["run"])
            self.assertEqual(auth.identity(auth.key())[0],pub)
            self.assertEqual(cli("doctor")["assets"],"VERIFIED_LOCAL_HASHES")
        finally:
            cli("stop")
        self.assertEqual(cli("doctor")["instance"]["state"],"stopped")

    def test_archive(self):
        src=self.base/"app"
        src.mkdir()
        (src/"example.txt").write_bytes(b"bounded")
        path=self.base/"preview.zip"
        with patch.dict(os.environ,GITHUB_SHA="a"*40):bundle(src,path)
        self.assertEqual(verify(path)["commit"],"a"*40)
        with zipfile.ZipFile(path,"a") as archive:archive.writestr("../escape",b"")
        with self.assertRaises(ValueError):verify(path)

    def test_offline_guard(self):
        from portable.release_guard import verify_candidate,GATES
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.exceptions import InvalidSignature
        import hashlib
        src=self.base/"app"
        src.mkdir()
        path=self.base/"preview.zip"
        with patch.dict(os.environ,GITHUB_SHA="a"*40):bundle(src,path)
        key=Ed25519PrivateKey.generate()
        doc=dict(version="0.3.3",channel="trusted-local-preview",arch="win-x64",commit="a"*40,
                 sha256=hashlib.sha256(path.read_bytes()).hexdigest(),gates=dict.fromkeys(GATES,"PASS"))
        def check(installed=(0,3,2),signer=key):
            statement=json.dumps(doc).encode()
            return verify_candidate(path,statement,signer.sign(statement),key.public_key().public_bytes_raw(),installed)
        self.assertEqual(check(),doc)
        duplicate=json.dumps(doc).replace('"version": "0.3.3"','"version": "0.3.3", "version": "0.3.3"').encode()
        with self.assertRaises(ValueError):
            verify_candidate(path,duplicate,key.sign(duplicate),key.public_key().public_bytes_raw(),(0,3,2))
        doc["version"]="00.3.3"
        with self.assertRaises(ValueError):check()
        doc["version"]="0.3.3"
        with self.assertRaises(InvalidSignature):check(signer=Ed25519PrivateKey.generate())
        with self.assertRaises(ValueError):check((0,4,0))
        doc["gates"]["W09"]="BLOCKED"
        with self.assertRaises(ValueError):check()

