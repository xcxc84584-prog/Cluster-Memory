"""C private native bridge; accepts fixture metadata only. Never a live permit."""
import ctypes as ct
from pathlib import Path
from common import Fault, require

U=ct.c_uint64
MAX_EXTENTS=65536
MAX_SIZE=1<<40
class Extent(ct.Structure):
    _fields_=[("origin",U),("offset",U),("length",U)]
class Range(ct.Structure):
    _fields_=[("begin",U),("end",U)]
ERROR={1:"INVALID_REQUEST",2:"OUT_OF_BOUNDS",3:"RESOURCE_LIMIT",4:"RANGE_DELETED",
       5:"MAPPING_UNAVAILABLE",6:"RESOURCE_LIMIT",7:"INTERNAL_ERROR"}

def number(v):
    require(type(v) is int and 0<=v<1<<64,"INVALID_REQUEST","Expected u64")
    return v
def check(rc):
    if rc: raise Fault(ERROR.get(rc,"INTERNAL_ERROR"),"C native metadata operation failed")
def library():
    try: dll=ct.CDLL(str(Path(__file__).resolve().parent/"native"/"cm_c_locator.dll"))
    except OSError as e: raise Fault("NATIVE_UNAVAILABLE","C native engine unavailable") from e
    dll.cm_c_abi.argtypes=[]; dll.cm_c_abi.restype=ct.c_uint32
    require(dll.cm_c_abi()==1,"VERSION_MISMATCH","C native ABI mismatch")
    dll.cm_c_geometry.argtypes=[U,U,U,U,ct.POINTER(U)];dll.cm_c_geometry.restype=ct.c_int
    dll.cm_c_map_point.argtypes=[U,U,U,U,U,ct.POINTER(U)];dll.cm_c_map_point.restype=ct.c_int
    dll.cm_c_project.argtypes=[ct.c_uint32,ct.c_uint32,ct.POINTER(Extent),U,ct.POINTER(Extent),U,U,U,ct.POINTER(Range),U,ct.POINTER(U),ct.POINTER(U)]
    dll.cm_c_project.restype=ct.c_int
    return dll
class Engine:
    def __init__(self): self.dll=library()
    def geometry(self,n,p,d,a):
        result=U()
        check(self.dll.cm_c_geometry(*(number(x) for x in (n,p,d,a)),ct.byref(result)))
        return result.value
    def point(self,n,p,d,a,x):
        result=U()
        rc=self.dll.cm_c_map_point(*(number(y) for y in (n,p,d,a,x)),ct.byref(result))
        if rc==4:return None
        check(rc); return result.value
    def project(self,code,old,now,start,end,complete=False):
        require(type(code) is int and 0<=code<=3 and type(complete) is bool,"INVALID_REQUEST","Invalid projection input")
        def array(rows):
            require(type(rows) is list and len(rows)<=MAX_EXTENTS,"RESOURCE_LIMIT","Extent budget exceeded")
            data=[]
            for row in rows:
                require(type(row) in (tuple,list) and len(row)==3,"INVALID_REQUEST","Invalid extent")
                data.append(Extent(*(number(x) for x in row)))
            return (Extent*len(data))(*data)
        a,b=array(old),array(now); count=U(); survived=U()
        # First bounded call obtains required result count. Second fills exact buffer.
        args=(code,int(complete),a,len(a),b,len(b),number(start),number(end))
        rc=self.dll.cm_c_project(*args,None,0,ct.byref(count),ct.byref(survived))
        if rc==4:return dict(status="NULL",code="RANGE_DELETED",ranges=[],survived=0)
        if rc!=6:check(rc)
        require(count.value<=MAX_EXTENTS,"RESOURCE_LIMIT","Projection output exceeds budget")
        out=(Range*count.value)()
        check(self.dll.cm_c_project(*args,out,len(out),ct.byref(count),ct.byref(survived)))
        return dict(status="OK",coverage="PARTIAL" if code>=2 and survived.value<end-start else "COMPLETE",
                    ranges=[(v.begin,v.end) for v in out],survived=survived.value)
