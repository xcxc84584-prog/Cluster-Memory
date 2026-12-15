"""Repeatable real local HTTP metrics workload, baseline or candidate checkout.

Run in a disposable development checkout; fresh state and session per run.
No data or credentials are printed. Timings are not TB or disk benchmarks.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import threading
import time


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--repo",type=Path,default=Path(__file__).resolve().parents[1])
    args=parser.parse_args()
    repo=args.repo.resolve()
    sys.path.insert(0,str(repo))
    os.chdir(repo)
    from common import call
    import security_client as auth
    from plugins.HTTPGateway.runtime import create_server
    with tempfile.TemporaryDirectory() as state:
        os.environ.update(CM_HOME=state,CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        call("MainCore","init",{"roots":[],"hosts":[]})
        auth.enroll()
        auth.open_session("1000")
        server,key=create_server(0)
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        def request(path,body=None,headers=None):
            conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=15)
            t=time.perf_counter()
            try:
                conn.request("POST" if body is not None else "GET","/api/v1/"+path,body,headers or {})
                response=conn.getresponse()
                raw=response.read()
                return response.status,len(raw),(time.perf_counter()-t)*1000,raw
            finally:conn.close()
        try:
            code,_,_,raw=request("session/bootstrap",json.dumps({"bootstrap":key}),
                                 {"Origin":server.origin,"Content-Type":"application/json"})
            if code!=200:raise RuntimeError("Bootstrap failed")
            token=json.loads(raw)["data"]["token"]
            headers={"Authorization":"Bearer "+token}
            def one(_):
                code,size,ms,_raw=request("metrics",headers=headers)
                return code,size,ms
            rows=[]
            for n in (1,4,8,16):
                t=time.perf_counter()
                cpu=time.process_time()
                with ThreadPoolExecutor(n) as pool:
                    result=list(pool.map(one,range(24)))
                elapsed=time.perf_counter()-t
                lat=sorted(x[2] for x in result)
                rows.append(dict(concurrency=n,requests=len(result),
                                 errors=sum(x[0]!=200 for x in result),
                                 elapsed_seconds=round(elapsed,6),
                                 requests_per_second=round(len(result)/elapsed,3),
                                 response_body_bytes_per_second=round(sum(x[1] for x in result)/elapsed,3),
                                 combined_client_gateway_cpu_seconds=round(time.process_time()-cpu,6),
                                 **{f"p{p}_ms":round(lat[math.ceil(len(lat)*p/100)-1],3) for p in (50,95,99)}))
            commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=repo,text=True).strip()
            print(json.dumps(dict(schema="web-metrics-benchmark/1",commit=commit,platform=platform.platform(),
                                  python=platform.python_version(),cpu_count=os.cpu_count(),
                                  workload="24 GET metrics per concurrency level; fresh state, local client and gateway",
                                  measurements=rows),sort_keys=True))
        finally:
            server.shutdown()
            worker.join()
            server.server_close()


if __name__=="__main__":
    main()
