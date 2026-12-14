"""Internal G ABI bridge; only pre-opened handles and bounded policy values."""
import ctypes as C
import os,msvcrt
from pathlib import Path
from common import require,Fault
CALLBACK=C.CFUNCTYPE(C.c_int,C.c_uint64,C.c_void_p)
def copy_native(source,dest,offset,length,chunk,check_bytes,check_seconds,check,*,buffers=None,profile=None,pipe=False):
    require(type(pipe) is bool and (not pipe or buffers is not None),'INVALID_CONFIG','GF pipe requires pipeline buffers')
    dll=Path(__file__).resolve().parent/'native'/('cm_gf_pipe.dll' if pipe else 'cm_native.dll')
    require(dll.is_file(),'NATIVE_UNAVAILABLE','Build G native engine first')
    try: lib=C.CDLL(str(dll))
    except OSError as e: raise Fault('NATIVE_UNAVAILABLE','Cannot load G native engine') from e
    lib.cm_native_abi.restype=C.c_uint32; lib.cm_native_abi.argtypes=[]
    require(lib.cm_native_abi()==1,'NATIVE_ABI_MISMATCH','Unsupported engine ABI')
    require(buffers is None or type(buffers)==int and 2<=buffers<=4,'INVALID_CONFIG','Pipeline requires 2-4 buffers')
    if pipe:
        lib.cm_gf_pipe_abi.argtypes=[];lib.cm_gf_pipe_abi.restype=C.c_uint32
        require(lib.cm_gf_pipe_abi()==1,'NATIVE_ABI_MISMATCH','Unsupported GF pipe ABI')
    fn=lib.cm_gf_pipe_v1 if pipe else lib.cm_copy_v1 if buffers is None else lib.cm_copy_pipeline_v1
    fn.argtypes=[C.c_size_t,C.c_size_t,C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint32,CALLBACK,C.c_void_p,C.POINTER(C.c_uint64),C.POINTER(C.c_ubyte),C.POINTER(C.c_uint32)]
    if buffers is not None:
        fn.argtypes=fn.argtypes[:5]+[C.c_uint32]+fn.argtypes[5:]+[C.POINTER(C.c_uint64)]
    fn.restype=C.c_int
    require(type(check_bytes)==int and 0<check_bytes<=2**63-1 and 0<check_seconds<=3600,'INVALID_CONFIG','Invalid native checkpoint')
    failure=[]
    @CALLBACK
    def cb(done,_):
        try: check(done); return 1
        except BaseException as e: failure.append(e); return 0
    total=C.c_uint64(); digest=(C.c_ubyte*32)(); err=C.c_uint32()
    args=[msvcrt.get_osfhandle(source.fileno()),msvcrt.get_osfhandle(dest.fileno()),offset,length,chunk]
    if buffers is not None: args.append(buffers)
    args.extend([check_bytes,int(check_seconds*1000),cb,None,C.byref(total),digest,C.byref(err)])
    if buffers is not None:
        metrics=(C.c_uint64*8)(); args.append(metrics)
    rc=fn(*args)
    if buffers is not None and profile is not None:
        profile.update(zip(('read_ns','hash_ns','write_ns','vu_ns','producer_wait_ns','consumer_wait_ns','callbacks','ring_bytes'),map(int,metrics)))
    if failure: raise failure[0]
    codes={1:'INVALID_RESOURCE',2:'SOURCE_READ_FAILED',3:'WRITE_FAILED',4:'NATIVE_HASH_FAILED',5:'ACCESS_DENIED',6:'NATIVE_ENGINE_FAILED'}
    require(rc==0,codes.get(rc,'NATIVE_ENGINE_FAILED'),'Native copy failed (status %d, OS %d)'%(rc,err.value))
    require(total.value==length,'INTEGRITY_ERROR','Native length mismatch')
    return total.value,bytes(digest).hex()
