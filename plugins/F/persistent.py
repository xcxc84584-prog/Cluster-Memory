"""F2 persistent registry; explicit format binding, immutable function versions.
SQLite is F-owned metadata, not source storage. All access is through authenticated F.
"""
import json, sqlite3, uuid, hashlib
from contextlib import contextmanager
from dataclasses import asdict
from common import state_dir
from security_wire import canonical
from .registry import Registry, FError, check, ref, COORD_TEXT, COORD_FIXED

MAX_FUNCTIONS=256
MAX_BINDINGS=512
BUILTINS=tuple(x+"@1.0.0" for x in ("utf8","utf16le","utf16be"))
CVS=(COORD_TEXT,COORD_FIXED)
READ_OPS=("function.list","function.inspect","function.validate","binding.list")
WRITE_OPS=("function.declare","function.bind","function.unbind","function.remove")
ALL_OPS=READ_OPS+WRITE_OPS

def cv_check(cv):
    check(cv in CVS,"VERSION_MISMATCH","F2.REGISTRY","Unknown coordinate version")
    return cv

def validate(spec):
    return Registry().declare(spec)

@contextmanager
def transaction(write=False):
    c=sqlite3.connect(state_dir()/"f_registry.db",timeout=10)
    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("BEGIN IMMEDIATE") # serialize small metadata transactions, including bootstrap
        c.execute("""CREATE TABLE IF NOT EXISTS functions(
          id TEXT PRIMARY KEY, spec TEXT NOT NULL, retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN(0,1)))""")
        c.execute("""CREATE TABLE IF NOT EXISTS bindings(
          format_ref TEXT NOT NULL, cv TEXT NOT NULL, function_id TEXT NOT NULL,
          generation TEXT NOT NULL, PRIMARY KEY(format_ref,cv),
          FOREIGN KEY(function_id) REFERENCES functions(id))""")
        for f in Registry().list():
            c.execute("INSERT OR IGNORE INTO functions(id,spec) VALUES(?,?)",
                      (f.id,canonical(asdict(f)).decode("ascii")))
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()

def active(c,key):
    key=ref(key)
    row=c.execute("SELECT spec,retired FROM functions WHERE id=?",(key,)).fetchone()
    check(row is not None and not row[1],"FUNCTION_NOT_FOUND","F2.REGISTRY","Function missing or retired",function_id=key)
    f=validate(json.loads(row[0]))
    check(f.id==key,"FUNCTION_INVALID","F2.REGISTRY","Registry identity mismatch")
    return f

def choose(c,fmt,cv=None):
    fmt=ref(fmt)
    if cv is not None: cv_check(cv)
    rows=c.execute("SELECT cv,function_id,generation FROM bindings WHERE format_ref=?"+(" AND cv=?" if cv is not None else "")+" ORDER BY cv",(fmt,cv) if cv is not None else (fmt,)).fetchall()
    check(rows,"NO_FUNCTION","F1.SELECT","No persistent format binding",format_ref=fmt,coordinate_version=cv)
    check(len(rows)==1,"FUNCTION_AMBIGUOUS","F1.SELECT","Choose coordinate version explicitly",format_ref=fmt)
    version,key,generation=rows[0]; f=active(c,key)
    check(f.coordinate_version==version,"VERSION_MISMATCH","F1.SELECT","Stored coordinate version differs")
    token=hashlib.sha256(canonical([fmt,version,generation,asdict(f)])).hexdigest()
    return f,token

def resolve(fmt,cv=None):
    with transaction() as c: return choose(c,fmt,cv)

def operation(op,p,checkpoint):
    keys={"function.list":set(),"function.inspect":{"function_id"},"function.validate":{"spec"},
          "binding.list":set(),"function.declare":{"spec"},"function.bind":{"format_ref","function_id","coordinate_version"},
          "function.unbind":{"format_ref","coordinate_version"},"function.remove":{"function_id"}}
    check(op in keys and set(p)==keys[op],"INVALID_REQUEST","F2.REGISTRY","Unexpected registry arguments")
    if op=="function.validate":
        checkpoint(); return {"function":asdict(validate(p["spec"]))}
    with transaction(op in WRITE_OPS) as c:
        checkpoint()
        if op=="function.list":
            result={"functions":[dict(json.loads(s),retired=bool(r)) for s,r in c.execute("SELECT spec,retired FROM functions ORDER BY id")]}
        elif op=="binding.list":
            result={"bindings":[dict(format_ref=f,coordinate_version=v,function_id=k,binding_token=choose(c,f,v)[1]) for f,v,k in c.execute("SELECT format_ref,cv,function_id FROM bindings ORDER BY format_ref,cv")]}
        elif op=="function.inspect":
            result={"function":asdict(active(c,p["function_id"]))}
        elif op=="function.declare":
            f=validate(p["spec"]); data=canonical(asdict(f)).decode("ascii")
            row=c.execute("SELECT spec,retired FROM functions WHERE id=?",(f.id,)).fetchone()
            if row:
                check(not row[1] and row[0]==data,"FUNCTION_INVALID","F2.DECLARE","Function version immutable or retired")
            else:
                check(c.execute("SELECT COUNT(*) FROM functions").fetchone()[0]<MAX_FUNCTIONS,
                      "RESOURCE_LIMIT","F2.DECLARE","Function quota exhausted")
                c.execute("INSERT INTO functions(id,spec) VALUES(?,?)",(f.id,data))
            result={"function":asdict(f)}
        elif op=="function.bind":
            fmt=ref(p["format_ref"]); cv=cv_check(p["coordinate_version"]); f=active(c,p["function_id"])
            check(f.coordinate_version==cv,"VERSION_MISMATCH","F2.BIND","Coordinate convention differs")
            row=c.execute("SELECT function_id FROM bindings WHERE format_ref=? AND cv=?",(fmt,cv)).fetchone()
            check(row is None or row[0]==f.id,"FUNCTION_AMBIGUOUS","F2.BIND","Unbind explicitly before replacing")
            if row is None:
                check(c.execute("SELECT COUNT(*) FROM bindings").fetchone()[0]<MAX_BINDINGS,
                      "RESOURCE_LIMIT","F2.BIND","Binding quota exhausted")
                c.execute("INSERT INTO bindings VALUES(?,?,?,?)",(fmt,cv,f.id,uuid.uuid4().hex))
            result={"format_ref":fmt,"coordinate_version":cv,"function_id":f.id,"binding_token":choose(c,fmt,cv)[1]}
        elif op=="function.unbind":
            fmt=ref(p["format_ref"]); cv=cv_check(p["coordinate_version"])
            result={"removed":bool(c.execute("DELETE FROM bindings WHERE format_ref=? AND cv=?",(fmt,cv)).rowcount)}
        else:
            key=ref(p["function_id"]); active(c,key)
            check(key not in BUILTINS,"ACCESS_DENIED","F2.REMOVE","Built-in function cannot retire")
            check(not c.execute("SELECT 1 FROM bindings WHERE function_id=?",(key,)).fetchone(),
                  "FUNCTION_IN_USE","F2.REMOVE","Unbind function first")
            c.execute("UPDATE functions SET retired=1 WHERE id=?",(key,))
            result={"retired":key}
        checkpoint()
        return result
