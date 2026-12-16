"""Development loopback Gateway; single process, no authority or business storage."""
import json, uuid, os
from .tasks import HG_T004
from .tasks.HG_T005 import Scope
import hashlib
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit
from common import call, Fault
from .tasks import HG_T001 as admission, HG_T002 as dispatch, HG_T003 as reply
ROOT=Path(__file__).resolve().parent
CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'"
MIME={".js":"text/javascript; charset=utf-8",".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".svg":"image/svg+xml"}
def create_server(port=8000,reader=call,owner_review=False):
    contract=json.loads((ROOT/"SubCore/contract.json").read_text(encoding="utf-8"))
    routes=json.loads((ROOT/"route_manifest.json").read_text(encoding="utf-8"))
    manifest=reader("UI","assets.manifest",{})
    # Only the public manifest returned by Linker is consumed; no UI task import.
    from common import require
    require(manifest.get("integrity")=="VERIFIED_LOCAL_HASHES","HASH_MISMATCH","UI assets not verified")
    assets=manifest["manifest"]["assets"]
    ui_root=ROOT.parent/"UI"
    reader("MainCore","status",{})
    scope=Scope(reader)
    names=set(assets)
    session=admission.Session(contract["bootstrap_ttl_seconds"],contract["session_ttl_seconds"])
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.trace=uuid.uuid4().hex
            self.request_id=uuid.uuid4().hex
            self.response_status=503
            self.connection.settimeout(10)
            self.written=0
        def log_message(self,*args): pass
        def response(self,status,data,content_type="application/json"):
            self.response_status=status
            self.send_response(status)
            if getattr(self,"cookie",None):
                self.send_header("Set-Cookie",self.cookie+"; Path=/api/v1/; HttpOnly; SameSite=Strict")
            for k,v in {"Content-Type":content_type,"Content-Length":str(len(data)),"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Content-Security-Policy":CSP,"X-Frame-Options":"DENY","Connection":"close"}.items(): self.send_header(k,v)
            self.end_headers();self.wfile.write(data);self.close_connection=True
            self.written=len(data)
            with self.server.lock:self.server.sent+=len(data)
        def answer(self,status,data=None,code=None):
            self.response(status,json.dumps(reply.envelope(code is None,data,code,self.trace,self.request_id),ensure_ascii=True,separators=(",",":")).encode())
        def fault(self,e):
            status={"SESSION_REVOKED":403,"SESSION_EXPIRED":401,"APPROVAL_REQUIRED":403,"AUTH_REQUIRED":401,"FEATURE_DISABLED":501,"INVALID_REQUEST":400,"GENERATION_CONFLICT":409,"POLICY_CHANGED":409,"RESOURCE_LIMIT":413,"RATE_LIMIT":429,"ACCESS_DENIED":403,"NOT_FOUND":404,"NOT_SUPPORTED":501,"INVALID_ARGUMENT":400,"LOG_CURSOR_RESET":409,"LOG_EVENT_TOO_LARGE":413,"RETRIEVAL_HISTORY_UNAVAILABLE":409,"REVISION_CHANGED":409,"VERSION_CONFLICT":409,"INVALID_SIGNATURE":401,"INVALID_ID":400,"INVALID_SOURCE":400,"INVALID_RESOURCE":400,"INVALID_PERMISSION":400,"SOURCE_NOT_FOUND":404,"SPACE_NOT_FOUND":404,"SPACE_EXISTS":409,"RUNTIME_BUSY":503,"INSTANCE_NOT_FOUND":404,"UNSUPPORTED_TARGET":400,"UNSUPPORTED_PLATFORM":501,"OUT_OF_BOUNDS":400,"VERSION_MISMATCH":409}.get(e.code,503)
            self.answer(status,code=e.code);return status
        def do_GET(self):
            start=time.monotonic();route="GET unknown";status=503
            try:
                self.server.admit()
                admission.CP(self.headers,self.server.authority,self.server.origin,"GET")
                url=urlsplit(self.path);path=url.path
                if path=="/health":self.answer(200,{"gateway":"running","runtime_ready":self.server.ready});return
                if path.startswith("/api/"):
                    route="GET "+path if "GET "+path in routes else "GET unknown"
                    session.VU(self.headers)
                    if route in ("GET /api/v1/spaces/tree","GET /api/v1/spaces/children","GET /api/v1/lists/external"):session.browserVU(self.headers)
                    if route=="GET /api/v1/events":
                        dispatch.CP(route,url.query,routes)
                        HG_T004.AE(self,session,reader)
                        status=200
                        return
                    data=dispatch.AE("GET "+path,url.query,routes,reader,scope,self.trace,self.server);session.VU(self.headers);self.answer(200,data);status=200;return
                name="index.html" if path=="/" else path.removeprefix("/assets/") if path.startswith("/assets/") else path[1:]
                if name not in names or "/" in name:raise Fault("NOT_FOUND","Resource not found")
                p=ui_root/"dist"/name
                if p.is_symlink() or not p.is_file():raise Fault("NOT_FOUND","Resource not found")
                meta=assets[name]
                with p.open("rb") as stream:data=stream.read(meta["bytes"]+1)
                require(len(data)==meta["bytes"] and hashlib.sha256(data).hexdigest()==meta["sha256"],"HASH_MISMATCH","UI asset changed")
                self.response(200,data,MIME.get(p.suffix,"application/octet-stream"))
            except Fault as e:status=self.fault(e)
            except (ValueError,TypeError):self.answer(400,code="INVALID_ARGUMENT");status=400
            except Exception:self.answer(503,code="GATEWAY_UNAVAILABLE")
            finally:
                if self.path.startswith("/api/"):
                    self.server.observe(self.response_status,(time.monotonic()-start)*1000)
                    reply.TrLog(route,self.response_status,start,self.trace,self.written,self.request_id)
        def json_body(self,limit):
            lengths=self.headers.get_all("Content-Length") or []
            require(not self.headers.get_all("Transfer-Encoding") and
                    self.headers.get_all("Content-Type")==["application/json"] and
                    len(lengths)==1 and lengths[0].isascii() and lengths[0].isdigit() and
                    len(lengths[0])<=5 and 1<=int(lengths[0])<=limit,
                    "INVALID_ARGUMENT","Invalid JSON body")
            raw=self.rfile.read(int(lengths[0]))
            require(len(raw)==int(lengths[0]),"INVALID_ARGUMENT","Incomplete JSON body")
            return json.loads(raw,object_pairs_hook=admission.unique_object)
        def do_POST(self):
            start=time.monotonic();status=503;route="POST unknown"
            try:
                self.server.admit()
                admission.CP(self.headers,self.server.authority,self.server.origin,"POST")
                if "POST "+self.path in routes:
                    session.VU(self.headers)
                    route="POST "+self.path
                    if route not in ("POST /api/v1/spaces/mount","POST /api/v1/spaces/unmount") or not self.server.mount_admin:
                        raise Fault("NOT_SUPPORTED","Authorized administration unavailable")
                    p=self.json_body(32768)
                    result=session.mutate(self.headers,lambda:dispatch.storage_AE(route,p,scope,self.server,self.trace))
                    self.answer(200,result);status=200;return
                if self.path=="/api/v1/session/revoke":
                    route="POST session.revoke";session.revoke(self.headers);self.cookie="cm_web=; Max-Age=0";self.answer(200,{"revoked":True});status=200;return
                if self.path!="/api/v1/session/bootstrap":raise Fault("NOT_FOUND","Route not found")
                route="POST session.bootstrap"
                p=self.json_body(contract["request_max_bytes"])
                if type(p) is not dict or set(p)!={"bootstrap"}:raise Fault("INVALID_ARGUMENT","Invalid bootstrap request")
                browser=self.headers.get("X-CM-Session")=="cookie"
                result=session.exchange(p["bootstrap"],browser)
                if browser:self.cookie="cm_web="+result.pop("_cookie")
                self.answer(200,result);status=200
            except Fault as e:status=self.fault(e)
            except (ValueError,TypeError):self.answer(400,code="INVALID_ARGUMENT");status=400
            except Exception:self.answer(503,code="GATEWAY_UNAVAILABLE")
            finally:
                self.server.observe(self.response_status,(time.monotonic()-start)*1000)
                reply.TrLog(route,self.response_status,start,self.trace,self.written,self.request_id)
    server=admission.GatewayServer(("127.0.0.1",port),Handler)
    server.owner_review=owner_review is True
    if server.owner_review:scope.owner_policy=bool(reader("B","ui.descriptor",{}).get("enabled"))
    server.mount_admin=(server.owner_review and not scope.owner_policy) or os.environ.get("CM_WEB_MOUNT_ADMIN")=="1"
    server.issue=session.issue
    server.disabled=set()
    server.ready=False
    server.authority="127.0.0.1:"+str(server.server_port)
    server.origin="http://"+server.authority
    return server,session.bootstrap

