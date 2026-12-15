"""Run inside the isolated interpreter against extracted files only."""
import http.client
import json
import sys
import threading
from pathlib import Path
from common import ROOT
from plugins.HTTPGateway.runtime import create_server

if ROOT.parent!=(Path(sys.executable).parent.parent):
    raise RuntimeError("Bundle interpreter mismatch")
server,key=create_server(0)
threading.Thread(target=server.serve_forever,daemon=True).start()
headers={"Origin":server.origin,"Content-Type":"application/json","X-CM-Session":"cookie"}
def exchange(path,body=None):
    conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=30)
    try:
        conn.request("GET" if body is None else "POST",path,body,headers)
        response=conn.getresponse()
        data=response.read()
        if response.status!=200:raise RuntimeError(f"Gateway status {response.status}")
        if response.getheader("Set-Cookie"):
            headers["Cookie"]=response.getheader("Set-Cookie").split(";")[0]
        return data
    finally:
        conn.close()

try:
    if b"app.js" not in exchange("/"):raise RuntimeError("Missing application shell")
    session=json.loads(exchange("/api/v1/session/bootstrap",json.dumps({"bootstrap":key})))
    headers["X-CM-CSRF"]=session["data"]["csrf"]
    snapshot=json.loads(exchange("/api/v1/init"))["data"]
    if snapshot["events"][-1]["type"]!="ready":raise RuntimeError("Shell failed")
    if not json.loads(exchange("/api/v1/session/revoke",""))["data"]["revoked"]:
        raise RuntimeError("Failed to revoke")
finally:
    server.shutdown()
    server.server_close()
