"""Local native streaming task: bounded memory, periodic authoritative VU."""
import os,time,hashlib,stat
from contextlib import contextmanager
from common import require,Fault,state_dir
from ..runtime import run,cp,vu,trlog,load_space
from ..adapters import resource
from linker.stream_wire import frame,meta,MAX_CHUNK
@contextmanager
def slot(c):
    # Cross-process admission limit. Windows releases locks when the process exits.
    import msvcrt
    folder=state_dir()/'runtime'; folder.mkdir(parents=True,exist_ok=True)
    for i in range(min(8,c.policy['stream_slots'])):
        f=(folder/('stream-%d.lock'%i)).open('a+b')
        try:
            if f.tell()==0: f.write(b'0'); f.flush()
            f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        except OSError: f.close(); continue
        try: yield
        finally:
            f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1); f.close()
        return
    raise Fault('RUNTIME_BUSY','All streaming slots in use')
def peak():
    import ctypes as C
    from ctypes import wintypes as W
    class PMC(C.Structure):
        _fields_=[('cb',W.DWORD),('PageFaultCount',W.DWORD)]+[(k,C.c_size_t) for k in ('PeakWorkingSetSize','WorkingSetSize','QuotaPeakPagedPoolUsage','QuotaPagedPoolUsage','QuotaPeakNonPagedPoolUsage','QuotaNonPagedPoolUsage','PagefileUsage','PeakPagefileUsage')]
    p=PMC(); p.cb=C.sizeof(p); k=C.windll.kernel32; k.GetCurrentProcess.restype=W.HANDLE
    api=C.windll.psapi.GetProcessMemoryInfo; api.argtypes=[W.HANDLE,C.POINTER(PMC),W.DWORD]; api.restype=W.BOOL
    return int(p.PeakWorkingSetSize) if api(k.GetCurrentProcess(),C.byref(p),p.cb) else None
def identity(f):
    import ctypes as C,msvcrt
    from ctypes import wintypes as W
    class Info(C.Structure):
        _fields_=[('attrs',W.DWORD),('created',W.FILETIME),('accessed',W.FILETIME),('written',W.FILETIME),('volume',W.DWORD),('size_high',W.DWORD),('size_low',W.DWORD),('links',W.DWORD),('index_high',W.DWORD),('index_low',W.DWORD)]
    info=Info(); api=C.windll.kernel32.GetFileInformationByHandle
    api.argtypes=[W.HANDLE,C.POINTER(Info)]; api.restype=W.BOOL
    require(api(msvcrt.get_osfhandle(f.fileno()),C.byref(info)),'SOURCE_CHANGED','Cannot verify source handle')
    return (info.volume,info.index_high,info.index_low,info.size_high,info.size_low,info.written.dwHighDateTime,info.written.dwLowDateTime)
def path_identity(path):
    with path.open('rb',buffering=0) as probe: return identity(probe)
def AE(c,p,out,control):
    require(os.name=='nt','UNSUPPORTED_PLATFORM','Windows stream worker required')
    require(set(p)<= {'storage_id','resource','offset','length','data_plane','engine'},'INVALID_REQUEST','Invalid streaming payload')
    plane=p.get('data_plane','pipe'); require(plane in ('pipe','handle'),'INVALID_REQUEST','Invalid data plane')
    engine=p.get('engine','python'); require(engine in ('python','cpp20','cpp20-pipeline'),'INVALID_REQUEST','Unknown engine')
    require(engine=='python' or plane=='handle','INVALID_REQUEST','C++20 requires handle data plane')
    s=load_space(c,p.get('storage_id')); require(s['adapter']=='local','UNSUPPORTED_OPERATION','Streaming currently supports local regular files only')
    path=resource(c,s,p.get('resource','')); require(path.is_file(),'INVALID_RESOURCE','Regular file required')
    off=p.get('offset',0); n=p.get('length'); require(type(off)==int and 0<=off<=2**63-1 and (n is None or type(n)==int and n>=0),'OUT_OF_BOUNDS','Invalid stream range')
    chunk=min(MAX_CHUNK,c.policy['stream_chunk_bytes']); require(chunk>0,'INVALID_CONFIG','Invalid chunk')
    with slot(c),path.open('rb',buffering=0) as f:
        initial=os.fstat(f.fileno()); require(stat.S_ISREG(initial.st_mode),'INVALID_RESOURCE','Regular file required')
        fingerprint=identity(f); require(fingerprint==path_identity(path),'SOURCE_CHANGED','Source changed during open')
        require(off<=initial.st_size,'OUT_OF_BOUNDS','Offset beyond source')
        length=initial.st_size-off if n is None else n
        require(0<=length<=initial.st_size-off and length<=c.policy['stream_max_bytes'],'OUT_OF_BOUNDS','Stream range exceeds source or policy')
        f.seek(off); h=hashlib.sha256(); sent=0; checkpoint=0; t=time.perf_counter(); last=t
        meta(control,b'H',{'request_id':c.r['request_id'],'trace_id':c.r['trace_id'],'length':length,'offset':off,'chunk_bytes':chunk})
        profile={}
        if engine!='python':
            from ..native_bridge import copy_native
            def checkpoint_check(done):
                vu(c,p,8,True); require(identity(f)==fingerprint,'SOURCE_CHANGED','Source changed')
            sent,sha=copy_native(f,out,off,length,chunk,c.policy['stream_check_bytes'],c.policy['stream_check_seconds'],checkpoint_check,buffers=c.policy['stream_pipeline_buffers'] if engine=='cpp20-pipeline' else None,profile=profile)
        else:
            buf=bytearray(chunk); view=memoryview(buf)
            while sent<length:
                now=time.perf_counter()
                if sent-checkpoint>=c.policy['stream_check_bytes'] or now-last>=c.policy['stream_check_seconds']:
                    vu(c,p,8,True); require(identity(f)==fingerprint,'SOURCE_CHANGED','Source changed')
                    checkpoint=sent; last=now
                got=f.readinto(view[:min(chunk,length-sent)])
                require(got is not None and got>0,'SOURCE_CHANGED','Source truncated')
                data=view[:got]; h.update(data)
                if plane=='handle':
                    pos=0
                    while pos<got:
                        written=out.write(data[pos:]); require(written is not None and written>0,'WRITE_FAILED','Incomplete handle write'); pos+=written
                else: frame(out,b'D',data)
                sent+=got
            sha=h.hexdigest()
        out.flush()
        vu(c,p,8,True)
        require(identity(f)==fingerprint and path_identity(path)==fingerprint,'SOURCE_CHANGED','Source changed during transfer')
        dt=time.perf_counter()-t
        result={'request_id':c.r['request_id'],'trace_id':c.r['trace_id'],'bytes':sent,'sha256':sha,'seconds':dt,'worker_peak_rss_bytes':peak(),'mode':'DD-stream','data_plane':plane,'engine':engine}
        if profile: result['pipeline_profile']=profile
        c.log('PERFORMANCE','G2_T010_STREAM',bytes=sent,duration_ms=round(dt*1000,3),peak_rss_bytes=result['worker_peak_rss_bytes'],engine=engine,pipeline_profile=profile)
        return result
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p,out,control): return run(c,'G2_T010',p,lambda c,p:AE(c,p,out,control),CP,VU,TrLog,8,True)
