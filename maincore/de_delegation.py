"""MainCore-only bounded R delegation for D/E external List inspection."""
import hashlib,time,json
from common import require,request
from security_wire import canonical,unsigned,valid_mac,mac,mask
from linker.de_live_wire import PARENT,STEPS,parent_payload,child_spec
def digest(r):return hashlib.sha256(canonical(unsigned(r))).hexdigest()
def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_parent(
      sid TEXT NOT NULL,rid TEXT NOT NULL,trace TEXT NOT NULL,digest TEXT NOT NULL,
      target TEXT NOT NULL,body TEXT NOT NULL,expiry REAL NOT NULL,issued INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(sid,rid))""")
    c.execute("""CREATE TABLE IF NOT EXISTS de_child(
      sid TEXT NOT NULL,rid TEXT NOT NULL,parent TEXT NOT NULL,trace TEXT NOT NULL,
      digest TEXT NOT NULL,expiry REAL NOT NULL,step TEXT NOT NULL,
      PRIMARY KEY(sid,rid))""")
    for t in ("de_child","de_parent"):
        c.execute("DELETE FROM "+t+" WHERE sid IN (SELECT sid FROM sessions WHERE expires<=?)",(time.time(),))
def gate(row,pol):
    require(pol.get("external_lists_enabled") is True,"FEATURE_DISABLED","Owner must enable external Lists at initialization")
    require(mask(row[2])&mask(pol["max_rwxd"])&8==8,"ACCESS_DENIED","External List inspection requires R")
def parent_admit(c,r,sid,row,pol,expiry):
    gate(row,pol)
    require(r["target"] in ("D","E") and r["operation"]==PARENT and "delegation" not in r,
            "ACCESS_DENIED","Only external List inspection is registered")
    p=parent_payload(r["payload"])
    c.execute("INSERT INTO de_parent VALUES(?,?,?,?,?,?,?,0)",(sid,r["request_id"],r["trace_id"],digest(r),r["target"],canonical(p).decode("ascii"),expiry))
def live(c,sid,rid,trace):
    q=c.execute("SELECT trace,digest,target,body,expiry,issued FROM de_parent WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    require(q and q[0]==trace and q[4]>time.time(),"ACCESS_DENIED","List parent expired or missing")
    require(c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=? AND trace=? AND operation=?",(sid,rid,trace,PARENT)).fetchone(),
            "ACCESS_DENIED","List parent not admitted")
    return q
def issue(c,p,sid,row,pol):
    gate(row,pol)
    require(set(p)=={"session_id","parent","step"},"INVALID_REQUEST","Exact List delegation request required")
    parent=p["parent"];step=p["step"]
    require(type(parent) is dict and parent.get("target") in ("D","E") and parent.get("operation")==PARENT,
            "ACCESS_DENIED","Invalid List parent")
    a=parent.get("auth")
    require(type(a) is dict and a.get("session_id")==sid and valid_mac(row[1],{"session_id":sid,"request":unsigned(parent)},a.get("tag")),
            "ACCESS_DENIED","List parent signature mismatch")
    rid,trace=parent.get("request_id"),parent.get("trace_id")
    q=live(c,sid,rid,trace)
    require(q[1]==digest(parent) and q[2]==parent["target"],"ACCESS_DENIED","List parent scope mismatch")
    require(q[5]<len(STEPS) and step==STEPS[q[5]],"ACCESS_DENIED","List delegation step out of sequence")
    if q[5]:
        prev=c.execute("SELECT rid FROM de_child WHERE sid=? AND parent=? AND step=?",(sid,rid,STEPS[q[5]-1])).fetchone()
        require(prev and c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,prev[0])).fetchone(),
                "ACCESS_DENIED","Previous List child not admitted")
    target,op,payload=child_spec(json.loads(q[3]),step)
    child=request(target,op,payload,trace)
    child["delegation"]={"de_parent":rid,"step":step}
    child["auth"]={"session_id":sid,"tag":mac(row[1],{"session_id":sid,"request":child})}
    c.execute("INSERT INTO de_child VALUES(?,?,?,?,?,?,?)",(sid,child["request_id"],rid,trace,digest(child),q[4],step))
    c.execute("UPDATE de_parent SET issued=issued+1 WHERE sid=? AND rid=?",(sid,rid))
    return {"request":child}
def child_admit(c,r,sid,row,pol):
    gate(row,pol)
    q=c.execute("SELECT parent,trace,digest,expiry,step FROM de_child WHERE sid=? AND rid=?",(sid,r["request_id"])).fetchone()
    require(q and q[1]==r["trace_id"] and q[2]==digest(r) and q[3]>time.time()
        and r.get("delegation")=={"de_parent":q[0],"step":q[4]},"ACCESS_DENIED","Missing or invalid List delegation")
    parent=live(c,sid,q[0],q[1])
    target,op,p=child_spec(json.loads(parent[3]),q[4])
    require((r["target"],r["operation"],r["payload"])==(target,op,p),"ACCESS_DENIED","List child scope mismatch")
    return q[3]
def check(c,sid,rid,trace,needed,row,pol,op):
    if op not in (PARENT,"de.binding","de.snapshot"):return
    gate(row,pol)
    require(needed==8,"ACCESS_DENIED","List delegation is R only")
    if op==PARENT:live(c,sid,rid,trace);return
    q=c.execute("SELECT parent,trace,expiry FROM de_child WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    require(q and q[1]==trace and q[2]>time.time(),"ACCESS_DENIED","List child lease expired")
    live(c,sid,q[0],trace)
