"""MainCore C to F single-child authorization; nested F to G remains bounded."""
import hashlib,json,time
from common import require,request
from security_wire import canonical,unsigned,valid_mac,mac,mask
from linker.c_locator_wire import OPS,validate,child_spec
def digest(r):return hashlib.sha256(canonical(unsigned(r))).hexdigest()
def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS c_parent(
        sid TEXT,rid TEXT,trace TEXT,digest TEXT,op TEXT,body TEXT,expiry REAL,issued INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(sid,rid))""")
    c.execute("""CREATE TABLE IF NOT EXISTS c_child(
        sid TEXT,rid TEXT,parent TEXT,trace TEXT,digest TEXT,expiry REAL,PRIMARY KEY(sid,rid))""")
    for t in ("c_child","c_parent"):
        c.execute("DELETE FROM "+t+" WHERE sid IN (SELECT sid FROM sessions WHERE expires<=?)",(time.time(),))
def gate(row,pol):
    require(pol.get("locator_enabled") is True,"FEATURE_DISABLED","Owner must enable C locator at initialization")
    require(mask(row[2])&mask(pol["max_rwxd"])&8==8,"ACCESS_DENIED","C location requires R")
def admit(c,r,sid,row,pol,expiry):
    gate(row,pol)
    require(r["target"]=="C" and r["operation"] in OPS and "delegation" not in r,"ACCESS_DENIED","Invalid C parent")
    p=validate(r["operation"],r["payload"])
    c.execute("INSERT INTO c_parent VALUES(?,?,?,?,?,?,?,0)",(sid,r["request_id"],r["trace_id"],digest(r),r["operation"],canonical(p).decode("ascii"),expiry))
def live(c,sid,rid,trace):
    q=c.execute("SELECT trace,digest,op,body,expiry,issued FROM c_parent WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    require(q and q[0]==trace and q[4]>time.time(),"ACCESS_DENIED","C parent missing or expired")
    require(c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=? AND trace=? AND operation=?",(sid,rid,trace,q[2])).fetchone(),"ACCESS_DENIED","C parent not admitted")
    return q
def issue(c,p,sid,row,pol):
    gate(row,pol);require(set(p)=={"session_id","parent"},"INVALID_REQUEST","Exact C delegation request required")
    parent=p["parent"]
    require(type(parent) is dict and parent.get("target")=="C" and parent.get("operation") in OPS,"ACCESS_DENIED","Invalid C parent")
    a=parent.get("auth")
    require(type(a) is dict and a.get("session_id")==sid and valid_mac(row[1],{"session_id":sid,"request":unsigned(parent)},a.get("tag")),"ACCESS_DENIED","C parent signature mismatch")
    rid,trace=parent.get("request_id"),parent.get("trace_id");q=live(c,sid,rid,trace)
    require(q[1]==digest(parent) and not q[5],"ACCESS_DENIED","C parent scope mismatch or child already issued")
    op,payload=child_spec(q[2],json.loads(q[3]))
    child=request("F",op,payload,trace);child["delegation"]={"c_parent":rid}
    child["auth"]={"session_id":sid,"tag":mac(row[1],{"session_id":sid,"request":child})}
    c.execute("INSERT INTO c_child VALUES(?,?,?,?,?,?)",(sid,child["request_id"],rid,trace,digest(child),q[4]))
    c.execute("UPDATE c_parent SET issued=1 WHERE sid=? AND rid=?",(sid,rid))
    return {"request":child}
def child_admit(c,r,sid,row,pol):
    gate(row,pol)
    q=c.execute("SELECT parent,trace,digest,expiry FROM c_child WHERE sid=? AND rid=?",(sid,r["request_id"])).fetchone()
    require(q and q[1]==r["trace_id"] and q[2]==digest(r) and q[3]>time.time() and r.get("delegation")=={"c_parent":q[0]},
        "ACCESS_DENIED","Missing or invalid C child delegation")
    parent=live(c,sid,q[0],q[1]);op,p=child_spec(parent[2],json.loads(parent[3]))
    require((r["target"],r["operation"],r["payload"])==("F",op,p),"ACCESS_DENIED","C child scope differs")
    return q[3]
def check(c,sid,rid,trace,needed,row,pol,op):
    if op in OPS:
        gate(row,pol);require(needed==8,"ACCESS_DENIED","C locator is R only");live(c,sid,rid,trace);return
    q=c.execute("SELECT parent,trace,expiry FROM c_child WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    if q:
        gate(row,pol);require(needed==8 and q[1]==trace and q[2]>time.time(),"ACCESS_DENIED","C child lease expired or scope differs")
        live(c,sid,q[0],trace)
