"""F consumes an authenticated raw binary range without storing source bytes."""
import hashlib,json,subprocess,sys,time,threading
from common import ROOT,call,require,Fault
from f_limits import SOURCE_MAX,CHUNK_MAX,valid_range,OP,TARGET_MIN_BPS,TARGET_MAX_BPS,GFBuffer,GF_CARRY_PREFIX
from linker.stream_wire import receive

def verify(r,sid,g,checkpoint,*,offset=None,length=None,on_data=None):
    p=r["payload"]; off,n=(p["offset"],p["length"]) if offset is None else (offset,length)
    require(valid_range(off,n),"OUT_OF_BOUNDS","Invalid F range")
    require(g["size"]<=SOURCE_MAX,"RESOURCE_LIMIT","Source exceeds 1 TiB ceiling")
    require(off<=g["size"] and n<=g["size"]-off,"OUT_OF_BOUNDS","Range exceeds source")
    checkpoint()
    scope=dict(session_id=sid,parent=r,include_data=False,expected_revision=g["revision"],stream=True)
    if offset is not None: scope.update(range_offset=off,range_length=n)
    child=call("MainCore","auth.delegate",scope,r["trace_id"])["request"]
    require(child["target"]=="G" and child["operation"]==OP,"PROTOCOL_ERROR","Unexpected delegation")
    proc=None; monitor=None; timer=None; control=[]; failure=[]; expired=threading.Event(); ready=threading.Event()
    start=time.perf_counter(); h=hashlib.sha256(); received=0
    read_ns=hash_ns=consume_ns=blocks=0
    try:
        proc=subprocess.Popen([sys.executable,"-u","-m","linker.stream"],cwd=ROOT,
                   stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=CHUNK_MAX)
        def drain():
            try:
                for _ in range(3):
                    kind,data=receive(proc.stderr)
                    require(kind in (b"H",b"T",b"E"),"PROTOCOL_ERROR","Unexpected control frame")
                    control.append((kind,json.loads(data))); ready.set()
                    if kind in (b"T",b"E"): return
                raise Fault("PROTOCOL_ERROR","Excess control frames")
            except Exception as e: failure.append(e); ready.set()
        def expire():
            expired.set()
            try: proc.kill()
            except OSError: pass
        monitor=threading.Thread(target=drain,daemon=True); monitor.start()
        timer=threading.Timer(85,expire); timer.daemon=True; timer.start()
        proc.stdin.write(json.dumps(child,ensure_ascii=True).encode("ascii")); proc.stdin.close()
        require(ready.wait(85),"STREAM_TIMEOUT","Range header did not arrive")
        require(not failure and control,"PROTOCOL_ERROR","Missing range header")
        kind,header=control[0]
        if kind==b"E":raise Fault(header.get("code","STREAM_FAILED"),header.get("message","G range failed"))
        require(kind==b"H" and header.get("request_id")==child["request_id"] and header.get("trace_id")==child["trace_id"] and
                header.get("revision")==g["revision"] and header.get("offset")==off and header.get("length")==n and
                header.get("size")==g["size"] and header.get("resource_id")==g["resource_id"],
                "PROTOCOL_ERROR","Range header scope mismatch")
        require(header.get("engine") in ("python-readinto","cpp20-pipe-pipeline") and type(header.get("chunk_bytes")) is int and 0<header["chunk_bytes"]<=CHUNK_MAX,"PROTOCOL_ERROR","Invalid range engine or chunk")
        header_ns=int((time.perf_counter()-start)*1e9)
        buf=GFBuffer(CHUNK_MAX+GF_CARRY_PREFIX); view=memoryview(buf)[GF_CARRY_PREFIX:]
        while True:
            t=time.perf_counter_ns();got=proc.stdout.readinto(view);read_ns+=time.perf_counter_ns()-t
            if not got: break
            require(not expired.is_set(),"STREAM_TIMEOUT","Range exceeded time budget")
            require(received+got<=n,"INTEGRITY_ERROR","Unexpected excess binary data")
            t=time.perf_counter_ns();h.update(view[:got]);hash_ns+=time.perf_counter_ns()-t
            if on_data is not None:
                t=time.perf_counter_ns();on_data(view[:got]);consume_ns+=time.perf_counter_ns()-t
            received+=got;blocks+=1
        rc=proc.wait(timeout=10); monitor.join(timeout=10)
        require(not expired.is_set(),"STREAM_TIMEOUT","Range exceeded time budget")
        require(not monitor.is_alive(),"PROTOCOL_ERROR","Control stream did not terminate")
        for k,v in control:
            if k==b"E": raise Fault(v.get("code","STREAM_FAILED"),v.get("message","G range failed"))
        require(not failure and rc==0 and [k for k,_ in control]==[b"H",b"T"],"STREAM_FAILED","Incomplete range stream")
        header,trailer=control[0][1],control[1][1]
        for x in (header,trailer):
            require(x.get("request_id")==child["request_id"] and x.get("trace_id")==child["trace_id"] and x.get("revision")==g["revision"] and x.get("offset")==off,"PROTOCOL_ERROR","Range control identity mismatch")
        require(header["length"]==n and header["size"]==g["size"] and header["resource_id"]==g["resource_id"],
                "PROTOCOL_ERROR","Range header mismatch")
        require(trailer.get("engine")==header["engine"] and trailer.get("chunk_bytes")==header["chunk_bytes"] and trailer.get("data_plane")=="raw-handle","PROTOCOL_ERROR","Range engine or data plane changed")
        require(received==n==trailer["bytes"] and h.hexdigest()==trailer["sha256"],"INTEGRITY_ERROR","Independent length or SHA256 mismatch")
        checkpoint()
        elapsed=time.perf_counter()-start
        return dict(storage_id=g["storage_id"],resource_id=g["resource_id"],format_ref=g["format_ref"],
                    revision=g["revision"],size=g["size"],offset=off,bytes=received,sha256=h.hexdigest(),
                    verified=True,elapsed_seconds=elapsed,bytes_per_second=received/max(elapsed,1e-9),
                    producer_bytes_per_second=trailer["producer_bytes_per_second"],
                    producer_peak_rss_bytes=trailer["worker_peak_rss_bytes"],buffer_bytes=CHUNK_MAX+GF_CARRY_PREFIX,
                    producer_engine=trailer.get("engine"),producer_pipeline_profile=trailer.get("pipeline_profile",{}),
                    consumer_profile=dict(header_ns=header_ns,read_ns=read_ns,hash_ns=hash_ns,consume_ns=consume_ns,blocks=blocks),
                    target_min_bps=TARGET_MIN_BPS,target_max_bps=TARGET_MAX_BPS,data_plane="raw-handle")
    except (OSError,ValueError,subprocess.TimeoutExpired) as e:
        raise Fault("STREAM_FAILED","Binary range failed; no result committed") from e
    finally:
        if timer is not None: timer.cancel()
        if proc is not None:
            if proc.stdin and not proc.stdin.closed: proc.stdin.close()
            if proc.stdout: proc.stdout.close()
            if proc.poll() is None:
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            if monitor is not None: monitor.join(timeout=5)
            if proc.stderr: proc.stderr.close()
