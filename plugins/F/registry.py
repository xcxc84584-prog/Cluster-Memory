"""F1/F2/F5: immutable declarations and explicit versioned bindings.
In-memory stage-one registry; no external code execution or implicit format inference.
"""
from dataclasses import dataclass
from threading import RLock
import re

U64 = (1 << 64) - 1
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)
COORD_TEXT = "unicode-codepoint/1"
COORD_FIXED = "fixed-word/1"

class FError(Exception):
    def __init__(self, code, stage, message, **details):
        super().__init__(message)
        self.code, self.stage, self.details = code, stage, details
    def as_dict(self):
        return {"status":"error","code":self.code,"module":"F","stage":self.stage,
                "message":str(self),"details":self.details,
                "recoverable":self.code in {"NO_FUNCTION","FUNCTION_NOT_FOUND","REVISION_CHANGED"},
                "required_action":{"NO_FUNCTION":"DECLARE_AND_BIND_FUNCTION",
                  "FUNCTION_NOT_FOUND":"DECLARE_FUNCTION","REVISION_CHANGED":"REFRESH_RESOURCE"}.get(self.code)}

def check(ok, code, stage, message, **details):
    if not ok:
        raise FError(code, stage, message, **details)

def ref(value):
    check(isinstance(value,str) and len(value)<=100 and REF.fullmatch(value),
          "FUNCTION_INVALID","F2.REGISTRY","Expected id@semantic-version")
    return value

def uint(value, stage="F4.VALIDATE", code="OUTPUT_SCHEMA_INVALID"):
    check(type(value) is int and 0<=value<=U64,code,stage,"Expected unsigned 64-bit integer")
    return value

@dataclass(frozen=True)
class Function:
    id: str
    kind: str
    coordinate_version: str
    row_bytes: int = 0
    word_bytes: int = 0
    reverse: bool = True

class Registry:
    def __init__(self):
        self._functions = {}
        self._bindings = {}
        self._lock = RLock()
        for name in ("utf8","utf16le","utf16be"):
            self.declare({"id":name+"@1.0.0","kind":name,"coordinate_version":COORD_TEXT})

    def declare(self, spec):
        stage="F2.DECLARE"
        check(isinstance(spec,dict) and set(spec)<=
              {"id","kind","coordinate_version","row_bytes","word_bytes","reverse"},
              "FUNCTION_INVALID",stage,"Unknown declaration field")
        key=ref(spec.get("id"))
        kind=spec.get("kind")
        check(kind in ("utf8","utf16le","utf16be","fixed"),"FUNCTION_INVALID",stage,"Unsupported template")
        cv=spec.get("coordinate_version")
        check(cv==(COORD_FIXED if kind=="fixed" else COORD_TEXT),"VERSION_MISMATCH",stage,"Coordinate convention mismatch")
        row=spec.get("row_bytes",0); word=spec.get("word_bytes",0)
        uint(row,stage,"FUNCTION_INVALID"); uint(word,stage,"FUNCTION_INVALID")
        check((row>0 and word>0 and row%word==0) if kind=="fixed" else row==word==0,
              "FUNCTION_INVALID",stage,"Invalid layout")
        rev=spec.get("reverse",True)
        check(type(rev) is bool,"FUNCTION_INVALID",stage,"Invalid reverse flag")
        f=Function(key,kind,cv,row,word,rev)
        with self._lock:
            old=self._functions.get(key)
            check(old is None or old==f,"FUNCTION_INVALID",stage,"Function version is immutable")
            self._functions[key]=f
        return f

    def bind(self, format_ref, function_ref, coordinate_version):
        key=(ref(format_ref),coordinate_version)
        with self._lock:
            f=self._functions.get(ref(function_ref))
            check(f is not None,"FUNCTION_NOT_FOUND","F2.BIND","Unknown function")
            check(f.coordinate_version==coordinate_version,"VERSION_MISMATCH","F2.BIND","Coordinate version mismatch")
            check(key not in self._bindings or self._bindings[key]==f.id,
                  "FUNCTION_AMBIGUOUS","F2.BIND","Explicitly unbind before replacing an existing binding")
            self._bindings[key]=f.id

    def unbind(self, format_ref, coordinate_version):
        with self._lock:
            self._bindings.pop((ref(format_ref),coordinate_version),None)

    def select(self, format_ref, coordinate_version):
        with self._lock:
            key=self._bindings.get((ref(format_ref),coordinate_version))
            check(key is not None,"NO_FUNCTION","F1.SELECT","No explicit format/function binding",
                  format_ref=format_ref,coordinate_version=coordinate_version)
            f=self._functions.get(key)
            check(f is not None,"FUNCTION_NOT_FOUND","F1.SELECT","Bound function missing")
            return f

    def list(self):
        with self._lock:
            return tuple(self._functions.values())
