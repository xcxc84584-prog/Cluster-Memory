"""Bounded C++20 streaming scanner; carry at most three source bytes."""
import ctypes as ct
import os,time,threading,weakref
from pathlib import Path
from .registry import FError,check
from .engine import ERRORS
from f_limits import CHUNK_MAX,SOURCE_MAX,INDEX_STEP as STEP,INDEX_SCAN_WORKERS_MAX,INDEX_SCAN_WORKERS_DEFAULT,GFBuffer,GF_CARRY_PREFIX
U64=(1<<64)-1
class State(ct.Structure):
    _fields_=[(k,ct.c_uint64) for k in ("p","l","w","flags","last")]
class Point(ct.Structure):
    _fields_=[(k,ct.c_uint64) for k in ("p","l","w","flags")]
def load():
    try:
        dll=ct.CDLL(str(Path(__file__).resolve().parent/"native"/"cm_f_scan.dll"))
        dll.cm_f_scan_abi.argtypes=[]; dll.cm_f_scan_abi.restype=ct.c_uint
        check(dll.cm_f_scan_abi()==1,"VERSION_MISMATCH","F3.SCAN","Scan ABI mismatch")
        u=ct.c_uint64
        dll.cm_f_scan.argtypes=[ct.c_char_p,u,ct.c_int,ct.c_int,ct.POINTER(State),ct.POINTER(Point),u,ct.POINTER(u),ct.POINTER(u)]
        dll.cm_f_scan.restype=ct.c_int
        dll.cm_f_scan_locate.argtypes=[ct.c_char_p,u,ct.c_int,ct.POINTER(Point),ct.c_int,u,u,ct.POINTER(u),ct.POINTER(u)]
        dll.cm_f_scan_locate.restype=ct.c_int
        return dll
    except (OSError,AttributeError) as e:
        raise FError("NATIVE_UNAVAILABLE","F3.SCAN","Build native scan DLL") from e
class Scanner:
    def __init__(self,kind,saved=None):
        check(kind in ("utf8","utf16le","utf16be"),"FUNCTION_INVALID","F3.SCAN","Text encoding required")
        self.enc={"utf8":1,"utf16le":2,"utf16be":3}[kind]; self.dll=load()
        self.state=State(0,1,1,0,U64);self.carry=b""
        if saved is not None:
            self.state=State(*saved["state"]); self.carry=bytes.fromhex(saved["carry"])
            check(len(self.carry)<=3,"INDEX_CORRUPT","F3.SCAN","Invalid continuation")
        self.finished=False
    def feed(self,data,final=False):
        check(not self.finished and len(data)<=CHUNK_MAX,"RESOURCE_LIMIT","F3.SCAN","Invalid scanner input")
        raw=self.carry+bytes(data); cap=len(raw)//STEP+2
        pts=(Point*cap)(); n=ct.c_uint64(); used=ct.c_uint64()
        rc=self.dll.cm_f_scan(raw,len(raw),self.enc,int(final),ct.byref(self.state),pts,cap,ct.byref(n),ct.byref(used))
        if rc: raise FError(ERRORS.get(rc,"INTERNAL_ERROR"),"F3.SCAN","Incremental text decode failed",offset=self.state.p)
        self.carry=raw[used.value:]; self.finished=final
        check(len(self.carry)<=3 and (not final or not self.carry),"INDEX_CORRUPT","F3.SCAN","Invalid native continuation")
        return ct.string_at(ct.addressof(pts),n.value*32)
    def save(self):
        return {"state":[getattr(self.state,k) for k,_ in State._fields_],"carry":self.carry.hex()}
    @property
    def received(self): return self.state.p+len(self.carry)

def configured_workers():
    raw=os.environ.get("CM_F_SCAN_WORKERS")
    if raw is None: return min(INDEX_SCAN_WORKERS_DEFAULT,os.cpu_count() or 1)
    check(raw.isascii() and raw.isdecimal() and len(raw)<=2 and 1<=int(raw)<=INDEX_SCAN_WORKERS_MAX,
          "INVALID_CONFIG","F3.SCAN","CM_F_SCAN_WORKERS must be 1..8")
    return int(raw)

class GridScanner(Scanner):
    """Schema 2: absolute grid checkpoints, deterministic across chunk/worker counts."""
    def __init__(self,kind,saved=None,workers=None):
        super().__init__(kind,saved)
        self.workers=configured_workers() if workers is None else workers
        check(type(self.workers) is int and 1<=self.workers<=INDEX_SCAN_WORKERS_MAX,
              "INVALID_CONFIG","F3.SCAN","Worker limit exceeded")
        try:
            d=ct.CDLL(str(Path(__file__).resolve().parent/"native"/"cm_f_pool_scan.dll"))
            d.cm_f_parallel_abi.argtypes=[];d.cm_f_parallel_abi.restype=ct.c_uint
            check(d.cm_f_parallel_abi()==1,"VERSION_MISMATCH","F3.SCAN","Parallel scan ABI mismatch")
            u=ct.c_uint64
            d.cm_f_pool_abi.argtypes=[];d.cm_f_pool_abi.restype=ct.c_uint
            check(d.cm_f_pool_abi()==1,"VERSION_MISMATCH","F3.SCAN","Pool scan ABI mismatch")
            d.cm_f_pool_create.argtypes=[ct.c_uint,ct.POINTER(ct.c_void_p)];d.cm_f_pool_create.restype=ct.c_int
            d.cm_f_pool_destroy.argtypes=[ct.c_void_p];d.cm_f_pool_destroy.restype=None
            d.cm_f_pool_scan.argtypes=[ct.c_void_p,ct.c_void_p,u,ct.c_int,ct.c_int,ct.POINTER(State),ct.POINTER(Point),u,ct.POINTER(u),ct.POINTER(u),ct.POINTER(ct.c_uint)]
            d.cm_f_pool_scan.restype=ct.c_int
        except (OSError,AttributeError) as e:
            raise FError("NATIVE_UNAVAILABLE","F3.SCAN","Build native parallel scan DLL") from e
        self.parallel=d;self.max_workers_used=0;self.native_scan_ns=0
        self.borrowed_blocks=0;self.copied_input_bytes=0;self.pool_calls=0
        self._lock=threading.RLock();self._scratch=None
        self._handle=ct.c_void_p()
        rc=d.cm_f_pool_create(self.workers,ct.byref(self._handle))
        if rc: raise FError(ERRORS.get(rc,"INTERNAL_ERROR"),"F3.SCAN","Cannot allocate scanner pool")
        self._finalizer=weakref.finalize(self,d.cm_f_pool_destroy,self._handle)
    def close(self):
        with self._lock:
            self._finalizer()
            self._handle=ct.c_void_p()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def feed(self,data,final=False):
        with self._lock:
            check(bool(self._handle),"INVALID_CONFIG","F3.SCAN","Scanner pool closed")
            check(not self.finished and len(data)<=CHUNK_MAX,"RESOURCE_LIMIT","F3.SCAN","Invalid scanner input")
            # The receiver owns a reserved three-byte headroom. Borrow its source bytes in-place.
            view=memoryview(data)
            check(view.ndim==1 and view.itemsize==1 and view.c_contiguous,
                  "INVALID_REQUEST","F3.SCAN","Contiguous byte buffer required")
            carry=len(self.carry);size=carry+len(view)
            if len(view) and not view.readonly and isinstance(view.obj,GFBuffer) and (
                 ct.addressof(ct.c_char.from_buffer(view))-ct.addressof(ct.c_char.from_buffer(view.obj))==GF_CARRY_PREFIX):
                view.obj[GF_CARRY_PREFIX-carry:GF_CARRY_PREFIX]=self.carry
                raw=memoryview(view.obj)[GF_CARRY_PREFIX-carry:GF_CARRY_PREFIX+len(view)]
                self.borrowed_blocks+=1
            elif not carry and not view.readonly:
                raw=view
            elif isinstance(data,bytes) and not carry:
                raw=data
            else:
                if self._scratch is None:self._scratch=bytearray(CHUNK_MAX+GF_CARRY_PREFIX)
                self._scratch[:carry]=self.carry
                self._scratch[carry:size]=view
                self.copied_input_bytes+=len(view)
                raw=memoryview(self._scratch)[:size]
            if size:
                anchor=ct.c_char_p(raw) if isinstance(raw,bytes) else ct.c_char.from_buffer(raw)
                pointer=ct.cast(anchor,ct.c_void_p) if isinstance(raw,bytes) else ct.c_void_p(ct.addressof(anchor))
            else:
                anchor=None;pointer=ct.c_void_p()
            cap=size//STEP+2;pts=(Point*cap)();n=ct.c_uint64();used=ct.c_uint64();actual=ct.c_uint()
            t=time.perf_counter_ns()
            rc=self.parallel.cm_f_pool_scan(self._handle,pointer,size,self.enc,int(final),ct.byref(self.state),pts,cap,ct.byref(n),ct.byref(used),ct.byref(actual))
            self.native_scan_ns+=time.perf_counter_ns()-t;self.pool_calls+=1
            if rc: raise FError(ERRORS.get(rc,"INTERNAL_ERROR"),"F3.SCAN","Parallel text decode failed",offset=self.state.p)
            self.max_workers_used=max(self.max_workers_used,actual.value)
            self.carry=bytes(raw[used.value:]);self.finished=final
            check(len(self.carry)<=3 and (not final or not self.carry),"INDEX_CORRUPT","F3.SCAN","Invalid parallel continuation")
            return ct.string_at(ct.addressof(pts),n.value*32)

def locate(kind,point,data,reverse,a,b):
    dll=load(); cp=Point(*point); x=ct.c_uint64(); y=ct.c_uint64()
    rc=dll.cm_f_scan_locate(data,len(data),{"utf8":1,"utf16le":2,"utf16be":3}[kind],ct.byref(cp),int(reverse),a,b,ct.byref(x),ct.byref(y))
    if rc: raise FError(ERRORS.get(rc,"INTERNAL_ERROR"),"F3.INDEX","Local scan rejected")
    return x.value,y.value
