"""Delegated binary range stream. Raw output handle + framed control.
G owns the source handle; F receives bytes, never a source path.
"""
import os,stat,time,hashlib
from common import require,Fault
from security_wire import canonical
from f_limits import SOURCE_MAX,SEGMENT_MAX,CHUNK_MAX,CHECK_BYTES,CHECK_SECONDS,valid_range,GF_NATIVE_THRESHOLD,GF_ENGINE_DEFAULT,GF_RING_BUFFERS_MIN,GF_RING_BUFFERS_MAX
from linker.stream_wire import meta
from ..runtime import run,cp,vu,trlog,load_space,load_format
from ..adapters import resource,root_path
from .G2_T010 import identity,path_identity,slot,peak

def AE(c,p,out,control):
    require("delegation" in c.r,"ACCESS_DENIED","F delegation required")
    require(set(p)=={"storage_id","resource","format_ref","expected_revision","offset","length","data_plane"},
            "INVALID_REQUEST","Unexpected range fields")
    require(p["data_plane"]=="handle" and valid_range(p["offset"],p["length"]),"OUT_OF_BOUNDS","Invalid F range")
    require(p["length"]<=c.policy["stream_max_bytes"],"RESOURCE_LIMIT","Range exceeds MainCore stream policy")
    s=load_space(c,p["storage_id"]); require(s["adapter"]=="local","UNSUPPORTED_OPERATION","Local range stream only")
    require(s["format"]==p["format_ref"],"VERSION_MISMATCH","Mounted format differs")
    load_format(c,s["format"])
    path=resource(c,s,p["resource"]); root=root_path(c,s["source"],s)
    rid=path.relative_to(root).as_posix() if root.is_dir() else path.name
    off,n=p["offset"],p["length"]; chunk=min(CHUNK_MAX,c.policy["stream_chunk_bytes"])
    require(chunk>0,"INVALID_CONFIG","Invalid range chunk")
    check_bytes=min(CHECK_BYTES,c.policy["stream_check_bytes"])
    check_seconds=min(CHECK_SECONDS,c.policy["stream_check_seconds"])
    require(check_bytes>0 and check_seconds>0,"INVALID_CONFIG","Invalid checkpoint policy")
    require(path.is_file(),"INVALID_RESOURCE","Regular file required")
    with slot(c),path.open("rb",buffering=0) as f:
        st=os.fstat(f.fileno()); require(stat.S_ISREG(st.st_mode),"INVALID_RESOURCE","Regular file required")
        require(st.st_size<=SOURCE_MAX,"RESOURCE_LIMIT","Source exceeds 1 TiB ceiling")
        require(off<=st.st_size and n<=st.st_size-off,"OUT_OF_BOUNDS","Range exceeds source")
        key=identity(f)
        revision=hashlib.sha256(canonical([s["storage_id"],rid,s["format"],str(path),key])).hexdigest()
        require(revision==p["expected_revision"] and path_identity(path)==key,"REVISION_CHANGED","Pinned source changed")
        def checkpoint():
            vu(c,p,8,False)
            require(identity(f)==key and path_identity(path)==key,"REVISION_CHANGED","Source changed during transfer")
        mode=os.environ.get("CM_GF_ENGINE",GF_ENGINE_DEFAULT)
        require(mode in ("auto","native","python"),"INVALID_CONFIG","CM_GF_ENGINE must be auto, native or python")
        native=mode=="native" or (mode=="auto" and n>=GF_NATIVE_THRESHOLD)
        engine="cpp20-pipe-pipeline" if native else "python-readinto"
        buffers=c.policy["stream_pipeline_buffers"]
        require(type(buffers) is int and GF_RING_BUFFERS_MIN<=buffers<=GF_RING_BUFFERS_MAX,"INVALID_CONFIG","Invalid GF pipeline ring size")
        checkpoint()
        meta(control,b"H",dict(request_id=c.r["request_id"],trace_id=c.r["trace_id"],offset=off,length=n,
                 revision=revision,size=st.st_size,resource_id=rid,chunk_bytes=chunk,engine=engine))
        start=time.perf_counter(); profile={}
        if native:
            from ..native_bridge import copy_native
            sent,digest=copy_native(f,out,off,n,chunk,check_bytes,check_seconds,lambda done:checkpoint(),
                                    buffers=buffers,profile=profile,pipe=True)
        else:
            buf=bytearray(chunk); view=memoryview(buf); f.seek(off); h=hashlib.sha256()
            sent=0; prev=0; last=start
            while sent<n:
                now=time.perf_counter()
                if sent-prev>=check_bytes or now-last>=check_seconds:
                    checkpoint(); prev=sent; last=time.perf_counter()
                got=f.readinto(view[:min(chunk,n-sent)])
                require(got and got>0,"REVISION_CHANGED","Source truncated")
                part=view[:got]; h.update(part); pos=0
                while pos<got:
                    written=out.write(part[pos:]); require(written and written>0,"WRITE_FAILED","Incomplete binary write"); pos+=written
                sent+=got
            digest=h.hexdigest()
        out.flush(); checkpoint()
        dt=time.perf_counter()-start
        result=dict(request_id=c.r["request_id"],trace_id=c.r["trace_id"],offset=off,bytes=sent,
             revision=revision,sha256=digest,seconds=dt,chunk_bytes=chunk,
             worker_peak_rss_bytes=peak(),data_plane="raw-handle",engine=engine,
             pipeline_profile=profile,
             producer_bytes_per_second=sent/max(dt,1e-9))
        c.log("PERFORMANCE","G2_T012",bytes=sent,duration_ms=round(dt*1000,3),chunk_bytes=chunk,engine=engine,pipeline_profile=profile)
        return result

def execute(c,p,out,control):
    return run(c,"G2_T012",p,lambda c,p:AE(c,p,out,control),cp,vu,trlog,8,False)

