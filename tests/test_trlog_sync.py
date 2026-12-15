import json, tempfile, unittest, os, threading, http.client
from unittest.mock import patch
from common import Fault, request, call
from maincore.__main__ import dispatch
from plugins.HTTPGateway.runtime import create_server

class SyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env=patch.dict(os.environ,{"CM_HOME":self.tmp.name});self.env.start();self.addCleanup(self.env.stop)
        self.send("init",{})
    def send(self,op,p): return dispatch(request("MainCore",op,p))
    def append(self,n):
        events=[{"timestamp":"2026-12-14T21:00:00+08:00","type":"INFO","message":str(i)} for i in range(n)]
        self.send("log.append",{"events":events});return events
    def test_watermark_and_increment(self):
        a=self.append(3)
        p=self.send("log.sync",{"limit":2})
        self.assertTrue(p["has_more"]);self.assertEqual([r["event"] for r in p["records"]],a[:2])
        b=self.append(1)
        q=self.send("log.sync",{"after":p["next_after"],"through":p["through"]})
        self.assertEqual([r["event"] for r in q["records"]],a[2:]);self.assertFalse(q["has_more"])
        r=self.send("log.sync",{"after":q["next_after"]})
        self.assertEqual([x["event"] for x in r["records"]],b)
        self.assertEqual(len({x["storage_id"] for x in p["records"]+q["records"]+r["records"]}),4)
        for payload in ({"after":"01"},{"after":0},{"through":"9999"},{"limit":201},{"operation":"log.delete"}):
            with self.assertRaises(Fault):self.send("log.sync",payload)
    def test_actual_linker_gateway(self):
        self.append(2)
        server,bootstrap=create_server(0)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        def req(method,path,body=None,token=None,origin=None):
            conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=20)
            headers={"Origin":origin or server.origin}
            if token:headers["Authorization"]="Bearer "+token
            if body is not None:headers["Content-Type"]="application/json"
            conn.request(method,path,body=body,headers=headers)
            r=conn.getresponse();out=r.status,json.loads(r.read());conn.close();return out
        self.assertEqual(req("GET","/api/v1/logs")[0],403)
        self.assertEqual(req("POST","/api/v1/session/bootstrap",json.dumps({"bootstrap":bootstrap}),origin="http://evil.invalid")[0],403)
        code,p=req("POST","/api/v1/session/bootstrap",json.dumps({"bootstrap":bootstrap}));self.assertEqual(code,200);token=p["data"]["token"]
        self.assertEqual(req("POST","/api/v1/session/bootstrap",json.dumps({"bootstrap":bootstrap}))[0],403)
        code,p=req("GET","/api/v1/logs?limit=2",token=token);self.assertEqual(code,200);self.assertEqual(len(p["data"]["records"]),2)
        code,p=req("GET","/api/v1/logs/query?limit=1&keyword=0",token=token);self.assertEqual(code,200);self.assertEqual(p["data"]["schema"],"trlog-browse/1");self.assertEqual(len(p["data"]["records"]),1)
        self.assertEqual(req("GET","/api/v1/logs/query?target=B",token=token)[0],400)
        self.assertEqual(req("GET","/api/v1/tags",token=token)[0],501)
        self.assertEqual(req("GET","/api/v1/logs?target=B",token=token)[0],400)
        self.assertEqual(req("GET","/api/v1/logs",token=token,origin="http://evil.invalid")[0],403)
        self.assertEqual(req("POST","/api/v1/session/revoke",token=token)[0],200)
        self.assertEqual(req("GET","/api/v1/logs",token=token)[0],403)
if __name__=="__main__":unittest.main()
