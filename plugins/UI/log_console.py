"""Explicit read-only local log console, not a general Gateway."""
import argparse
import hmac
import json
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from common import call, Fault
from .runtime import ROOT, load_contract

ROUTE="/__cm_log/sync"
CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'"
MIME={".js":"text/javascript; charset=utf-8",".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".svg":"image/svg+xml"}

def create_server(port=8000, reader=call):
    _,contract=load_contract()
    reader("UI","assets.manifest",{})
    reader("MainCore","status",{})
    names=set(contract["assets"])
    token=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)
        def log_message(self,*args): pass
        def response(self,status,data,content_type="application/json"):
            self.send_response(status)
            for k,v in {"Content-Type":content_type,"Content-Length":str(len(data)),"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Content-Security-Policy":CSP,"X-Frame-Options":"DENY","Connection":"close"}.items(): self.send_header(k,v)
            self.end_headers()
            self.wfile.write(data)
            self.close_connection=True
        def json(self,status,value):
            self.response(status,json.dumps(value,ensure_ascii=True,separators=(",",":")).encode())
        def host_ok(self):
            return self.headers.get_all("Host")==[self.server.authority]
        def do_GET(self):
            if not self.host_ok(): return self.json(403,{"ok":False,"code":"ACCESS_DENIED"})
            path=urlsplit(self.path).path
            name="index.html" if path=="/" else path[1:]
            if name not in names or "/" in name: return self.json(404,{"ok":False,"code":"NOT_FOUND"})
            p=ROOT/"dist"/name
            if p.is_symlink() or not p.is_file(): return self.json(404,{"ok":False,"code":"NOT_FOUND"})
            self.response(200,p.read_bytes(),MIME.get(p.suffix,"application/octet-stream"))
        def do_POST(self):
            if not self.host_ok() or self.headers.get_all("Origin")!=[self.server.origin] or self.path!=ROUTE:
                return self.json(403,{"ok":False,"code":"ACCESS_DENIED"})
            auth=self.headers.get_all("Authorization") or []
            if len(auth)!=1 or not hmac.compare_digest(auth[0].encode("utf-8"),("Bearer "+token).encode("ascii")):
                return self.json(403,{"ok":False,"code":"ACCESS_DENIED"})
            if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Type")!="application/json":
                return self.json(400,{"ok":False,"code":"INVALID_REQUEST"})
            lengths=self.headers.get_all("Content-Length") or []
            if len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0])>4 or not 1<=int(lengths[0])<=512:
                return self.json(400,{"ok":False,"code":"INVALID_REQUEST"})
            try:
                payload=json.loads(self.rfile.read(int(lengths[0])))
                if type(payload) is not dict or set(payload)-{"after","through","limit"}: raise ValueError()
                start=time.perf_counter()
                data=reader("MainCore","log.sync",payload)
                self.json(200,{"ok":True,"data":data,"duration_ms":round((time.perf_counter()-start)*1000,3)})
            except Fault as e:
                self.json(409,{"ok":False,"code":e.code})
            except (ValueError,TypeError):
                self.json(400,{"ok":False,"code":"INVALID_REQUEST"})
            except Exception:
                self.json(503,{"ok":False,"code":"LOG_SYNC_FAILED"})
    server=HTTPServer(("127.0.0.1",port),Handler)
    server.authority="127.0.0.1:"+str(server.server_port)
    server.origin="http://"+server.authority
    return server,token

def main():
    parser=argparse.ArgumentParser(description="Cluster Memory read-only local log console")
    parser.add_argument("--port",type=int,default=8000)
    args=parser.parse_args()
    try: server,token=create_server(args.port)
    except (Fault,OSError):
        raise SystemExit("Log console unavailable: initialize MainCore or check local port and resource integrity.")
    print("Open this private local session URL (do not share):",flush=True)
    print(server.origin+"/?view=logs#access="+token,flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__=="__main__": main()
