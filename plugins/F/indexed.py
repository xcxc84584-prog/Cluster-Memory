"""Immutable native sparse index + bounded batch execution.
Index lives for one request; source bytes are borrowed from immutable Snapshot.
No persistent cache, source copying or unauthenticated G access.
"""
import ctypes as ct
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from .engine import Engine, Snapshot, Coordinate, ERRORS, MAX_TEXT
from .registry import FError, check, uint

MAX_BATCH=10000
MAX_INDEX_BYTES=32*1024*1024
class Query(ct.Structure):
    _fields_=[("a",ct.c_uint64),("b",ct.c_uint64)]
class Result(ct.Structure):
    _fields_=[("a",ct.c_uint64),("b",ct.c_uint64),("scanned",ct.c_uint64),("code",ct.c_int),("reserved",ct.c_int)]

def load():
    try:
        d=ct.CDLL(str(Path(__file__).resolve().parent/"native"/"cm_f_index.dll"))
        d.cm_f_index_abi.argtypes=[]; d.cm_f_index_abi.restype=ct.c_uint
        check(d.cm_f_index_abi()==1,"VERSION_MISMATCH","F3.INDEX","Unsupported index ABI")
        u=ct.c_uint64; pu=ct.POINTER(u); pv=ct.c_void_p
        d.cm_f_index_create.argtypes=[ct.c_char_p,u,ct.c_int,ct.POINTER(pv),pu,pu]
        d.cm_f_index_create.restype=ct.c_int
        d.cm_f_index_destroy.argtypes=[pv]; d.cm_f_index_destroy.restype=None
        d.cm_f_index_batch.argtypes=[pv,ct.c_int,ct.POINTER(Query),u,ct.POINTER(Result)]
        d.cm_f_index_batch.restype=ct.c_int
        return d
    except (OSError,AttributeError) as e:
        raise FError("NATIVE_UNAVAILABLE","F3.INDEX","Build F native index DLL") from e

def native_error(rc):
    return FError(ERRORS.get(rc,"INTERNAL_ERROR"),"F3.INDEX","Indexed calculation rejected")

class SparseIndex:
    def __init__(self,snapshot,kind):
        check(kind in ("utf8","utf16le","utf16be"),"FUNCTION_INVALID","F3.INDEX","Text index needs explicit encoding")
        check(isinstance(snapshot,Snapshot) and snapshot.data is not None,"OUTPUT_SCHEMA_INVALID","F3.INDEX","Immutable snapshot required")
        check(snapshot.size<=MAX_TEXT,"RESOURCE_LIMIT","F3.INDEX","Text snapshot exceeds 32 MiB")
        self.snapshot=snapshot; self.dll=load(); self.ptr=ct.c_void_p()
        pts,mem=ct.c_uint64(),ct.c_uint64(); t=time.perf_counter_ns()
        rc=self.dll.cm_f_index_create(snapshot.data,snapshot.size,{"utf8":1,"utf16le":2,"utf16be":3}[kind],ct.byref(self.ptr),ct.byref(pts),ct.byref(mem))
        self.build_ns=time.perf_counter_ns()-t
        if rc: raise native_error(rc)
        self.points=pts.value; self.index_bytes=mem.value
        if self.index_bytes>MAX_INDEX_BYTES:
            self.close(); raise FError("RESOURCE_LIMIT","F3.INDEX","Index exceeds memory quota")
    def close(self):
        if self.ptr:
            self.dll.cm_f_index_destroy(self.ptr); self.ptr=ct.c_void_p()
    def __enter__(self): return self
    def __exit__(self,*a): self.close()
    def query(self,pairs,reverse=False,workers=1):
        check(self.ptr and 0<len(pairs)<=MAX_BATCH and workers in (1,2),
              "INVALID_REQUEST","F3.BATCH","Invalid index batch")
        n=len(pairs); qs=(Query*n)(*(Query(a,b) for a,b in pairs)); out=(Result*n)()
        def run(start,end):
            q=ct.cast(ct.byref(qs,start*ct.sizeof(Query)),ct.POINTER(Query))
            r=ct.cast(ct.byref(out,start*ct.sizeof(Result)),ct.POINTER(Result))
            rc=self.dll.cm_f_index_batch(self.ptr,int(reverse),q,end-start,r)
            if rc: raise native_error(rc)
        t=time.perf_counter_ns()
        used=2 if workers==2 and n>=2 else 1
        if used==2:
            with ThreadPoolExecutor(max_workers=2) as pool:
                a=pool.submit(run,0,n//2); b=pool.submit(run,n//2,n); a.result(); b.result()
        else: run(0,n)
        elapsed=time.perf_counter_ns()-t
        return list(out),dict(index_points=self.points,index_reserved_bytes=self.index_bytes,
              index_build_ns=self.build_ns,lookup_ns=elapsed,workers=used,
              max_scan_bytes=max(x.scanned for x in out),total_scan_bytes=sum(x.scanned for x in out))

def item_error(e):
    return {"status":"error","code":e.code,"stage":e.stage,"message":str(e)}

def batch(engine,snapshot,cv,direction,items,workers=1):
    check(direction in ("calculate","reverse") and type(items) is list and 0<len(items)<=MAX_BATCH
          and type(workers) is int and workers in (1,2),"INVALID_REQUEST","F3.BATCH","Batch requires 1..10000 items and 1 or 2 workers")
    f=engine.registry.select(snapshot.format_ref,cv); rev=direction=="reverse"
    check(not rev or f.reverse,"REVERSE_UNSUPPORTED","F3.BATCH","Function does not allow reverse")
    result=[None]*len(items); pairs=[]; positions=[]
    def parsed(x):
        if not rev: return (uint(x,"F3.BATCH","ADDRESS_OUT_OF_RANGE"),0)
        check(isinstance(x,dict) and set(x)=={"S","F","L","W","V"},"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Five coordinate fields required")
        c=Coordinate(**x)
        check((c.S,c.F)==(snapshot.storage_id,snapshot.resource_id),"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Resource identity mismatch")
        check(c.V==snapshot.revision,"REVISION_CHANGED","F4.VALIDATE","Revision mismatch")
        return (uint(c.L,"F4.VALIDATE","COORDINATE_OUT_OF_RANGE"),uint(c.W,"F4.VALIDATE","COORDINATE_OUT_OF_RANGE"))
    for i,x in enumerate(items):
        try: pairs.append(parsed(x)); positions.append(i)
        except FError as e: result[i]=item_error(e)
    def success(a,b):
        if rev:
            check(a<snapshot.size,"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Native address outside snapshot")
            return {"status":"success","address":a}
        check(a>0 and b>0,"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Native coordinate outside schema")
        return {"status":"success","coordinate":asdict(Coordinate(snapshot.storage_id,snapshot.resource_id,a,b,snapshot.revision))}
    metrics=dict(index_points=0,index_reserved_bytes=0,index_build_ns=0,lookup_ns=0,workers=1,max_scan_bytes=0,total_scan_bytes=0)
    if pairs and f.kind=="fixed":
        t=time.perf_counter_ns()
        for i,(a,b) in zip(positions,pairs):
            try:
                if rev:
                    p=engine.reverse(snapshot,cv,Coordinate(snapshot.storage_id,snapshot.resource_id,a,b,snapshot.revision)); result[i]=success(p,0)
                else:
                    c=engine.calculate(snapshot,cv,a); result[i]=success(c.L,c.W)
            except FError as e: result[i]=item_error(e)
        metrics["lookup_ns"]=time.perf_counter_ns()-t
    elif pairs:
        with SparseIndex(snapshot,f.kind) as ix:
            native,metrics=ix.query(pairs,rev,workers)
            for i,x in zip(positions,native):
                result[i]=item_error(native_error(x.code)) if x.code else success(x.a,x.b)
    return {"items":result,"metrics":metrics,"count":len(result),
            "success_count":sum(x["status"]=="success" for x in result)}
