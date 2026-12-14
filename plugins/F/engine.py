"""F3/F4 stage one: native computation on caller-provided immutable snapshots.
No G access, MainCore delegation, file reads, runtime registration, or implicit fallback.
"""
import ctypes as ct
from dataclasses import dataclass
from pathlib import Path
from .registry import FError, check, uint, ref

MAX_TEXT = 32*1024*1024
ERRORS={1:"ADDRESS_OUT_OF_RANGE",2:"ADDRESS_NOT_ALIGNED",3:"COORDINATE_OUT_OF_RANGE",
        4:"DECODE_ERROR",5:"FUNCTION_INVALID",6:"RESOURCE_LIMIT"}

@dataclass(frozen=True)
class Snapshot:
    storage_id: str
    resource_id: str
    revision: str
    format_ref: str
    size: int
    data: bytes | None = None

    def __post_init__(self):
        check(all(isinstance(v,str) and 0<len(v)<=1024 for v in
                  (self.storage_id,self.resource_id,self.revision)),
              "OUTPUT_SCHEMA_INVALID","F4.CONTEXT","Invalid resource identity")
        ref(self.format_ref)
        uint(self.size)
        check(self.data is None or (type(self.data) is bytes and len(self.data)==self.size),
              "OUTPUT_SCHEMA_INVALID","F4.CONTEXT","Snapshot size mismatch")

@dataclass(frozen=True)
class Coordinate:
    S: str
    F: str
    L: int
    W: int
    V: str

class Engine:
    def __init__(self, registry):
        self.registry=registry
        path=Path(__file__).resolve().parent/"native"/"cm_f_native.dll"
        try:
            dll=ct.CDLL(str(path))
            dll.cm_f_abi.argtypes=[]; dll.cm_f_abi.restype=ct.c_uint
            check(dll.cm_f_abi()==1,"VERSION_MISMATCH","F3.LOAD","Unsupported native ABI")
            u=ct.c_uint64; out=ct.POINTER(u)
            dll.cm_f_fixed.argtypes=[u,u,u,ct.c_int,u,u,u,out,out]
            dll.cm_f_fixed.restype=ct.c_int
            dll.cm_f_text.argtypes=[ct.c_char_p,u,ct.c_int,ct.c_int,u,u,u,out,out]
            dll.cm_f_text.restype=ct.c_int
        except (OSError,AttributeError) as exc:
            raise FError("NATIVE_UNAVAILABLE","F3.LOAD","Build F native ABI v1 first") from exc
        self._dll=dll

    def _invoke(self,snapshot,cv,reverse,p=0,l=0,w=0):
        f=self.registry.select(snapshot.format_ref,cv)
        check(not reverse or f.reverse,"REVERSE_UNSUPPORTED","F3.CALCULATE","Function does not allow reverse")
        a,b=ct.c_uint64(),ct.c_uint64()
        if f.kind=="fixed":
            rc=self._dll.cm_f_fixed(snapshot.size,f.row_bytes,f.word_bytes,int(reverse),p,l,w,ct.byref(a),ct.byref(b))
        else:
            check(snapshot.size<=MAX_TEXT,"RESOURCE_LIMIT","F3.CALCULATE","Stage-one text snapshot exceeds 32 MiB")
            check(snapshot.data is not None,"OUTPUT_SCHEMA_INVALID","F3.CALCULATE","Text requires complete immutable snapshot")
            enc={"utf8":1,"utf16le":2,"utf16be":3}[f.kind]
            rc=self._dll.cm_f_text(snapshot.data,snapshot.size,enc,int(reverse),p,l,w,ct.byref(a),ct.byref(b))
        if rc:
            raise FError(ERRORS.get(rc,"INTERNAL_ERROR"),"F3.CALCULATE","Native calculation rejected",
                         format_ref=snapshot.format_ref,function_id=f.id)
        return a.value,b.value

    def calculate(self,snapshot,cv,address):
        uint(address,"F3.CALCULATE","ADDRESS_OUT_OF_RANGE")
        l,w=self._invoke(snapshot,cv,False,p=address)
        check(l>0 and w>0,"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Native returned invalid coordinate")
        return Coordinate(snapshot.storage_id,snapshot.resource_id,l,w,snapshot.revision)

    def reverse(self,snapshot,cv,coordinate):
        check(isinstance(coordinate,Coordinate),"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Expected Coordinate")
        check((coordinate.S,coordinate.F)==(snapshot.storage_id,snapshot.resource_id),
              "OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Resource identity mismatch")
        check(coordinate.V==snapshot.revision,"REVISION_CHANGED","F4.VALIDATE","Revision mismatch")
        l=uint(coordinate.L,"F4.VALIDATE","COORDINATE_OUT_OF_RANGE")
        w=uint(coordinate.W,"F4.VALIDATE","COORDINATE_OUT_OF_RANGE")
        p,_=self._invoke(snapshot,cv,True,l=l,w=w)
        check(p<snapshot.size,"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Native address outside snapshot")
        return p
