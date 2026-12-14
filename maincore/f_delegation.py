"""Stage-two F -> G scoped delegation, inside MainCore's transaction.
Trusted local account, not an adversarial same-account boundary.
"""
import hashlib, time
from common import require, request
from security_wire import canonical, mac, unsigned, mask, valid_mac
from f_limits import OP as STREAM_OP, PARENT_OP, valid_range, INDEX_OPS, INDEX_BUILD, INDEX_LOCATE, INDEX_SEGMENT, INDEX_WINDOW
F_OPS = ("calculate", "reverse", "batch", PARENT_OP)+INDEX_OPS
REG_READ = ("function.list","function.inspect","function.validate","binding.list")
REG_WRITE = ("function.declare","function.bind","function.unbind","function.remove")
ALL_F_OPS = F_OPS + REG_READ + REG_WRITE

def need_for(op):
    return 12 if op in REG_WRITE else 8
G_OP = "resource.snapshot"
MAX_CHILDREN = 4

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS f_parent (
      sid TEXT NOT NULL, rid TEXT NOT NULL, trace TEXT NOT NULL,
      digest TEXT NOT NULL, storage TEXT NOT NULL, resource TEXT NOT NULL,
      format_ref TEXT NOT NULL, template TEXT NOT NULL, expiry REAL NOT NULL,
      issued INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(sid,rid))""")
    c.execute("""CREATE TABLE IF NOT EXISTS f_child (
      sid TEXT NOT NULL, rid TEXT NOT NULL, parent TEXT NOT NULL,
      trace TEXT NOT NULL, digest TEXT NOT NULL, expiry REAL NOT NULL,
      PRIMARY KEY(sid,rid))""")
    # Retain child records for the session lifetime so expired children cannot
    # accidentally be treated as ordinary accepted G requests.
    for table in ("f_child", "f_parent"):
        c.execute("DELETE FROM "+table+" WHERE sid IN (SELECT sid FROM sessions WHERE expires<=?)",(time.time(),))

def digest(r):
    return hashlib.sha256(canonical(unsigned(r))).hexdigest()

def parent_admit(c,r,sid,row,expiry,delegated=False):
    p=r["payload"]
    op=r["operation"]; need=need_for(op)
    require(op in ALL_F_OPS and ("delegation" not in r or (delegated and op in ("calculate","reverse"))),
            "ACCESS_DENIED","Unsupported F operation")
    require(mask(row[2]) & need == need,"ACCESS_DENIED","F permission insufficient")
    if op in REG_READ+REG_WRITE:
        c.execute("INSERT INTO f_parent VALUES(?,?,?,?,?,?,?,?,?,0)",(sid,r["request_id"],r["trace_id"],digest(r),"","","","registry",expiry))
        return
    require(all(isinstance(p.get(k),str) and 0<len(p[k])<=1024
                for k in ("storage_id","format_ref")),
            "INVALID_REQUEST","Explicit storage and format required")
    name=p.get("resource","")
    require(isinstance(name,str) and len(name)<=1024,"INVALID_REQUEST","Invalid resource")
    if op==PARENT_OP:
        require(set(p)<={"storage_id","resource","format_ref","offset","length"} and valid_range(p.get("offset"),p.get("length")),"OUT_OF_BOUNDS","Invalid F range scope")
    if op in INDEX_OPS:
        base={"storage_id","resource","format_ref","coordinate_version","binding_token"}
        extras={"offset","length"} if op==INDEX_BUILD else {"direction","address","coordinate"} if op==INDEX_LOCATE else set()
        require(set(p)<=base|extras,"INVALID_REQUEST","Unexpected index payload")
        if op==INDEX_BUILD:
            require(valid_range(p.get("offset"),p.get("length")) and p["offset"]%INDEX_SEGMENT==0 and p["length"]<=INDEX_SEGMENT,"OUT_OF_BOUNDS","Invalid index build range")
        elif op==INDEX_LOCATE:
            require(p.get("direction") in ("calculate","reverse"),"INVALID_REQUEST","Invalid index direction")
            if p["direction"]=="calculate": require(type(p.get("address")) is int and 0<=p["address"]<2**40 and "coordinate" not in p,"ADDRESS_OUT_OF_RANGE","Invalid index address")
            else: require(isinstance(p.get("coordinate"),dict) and "address" not in p,"INVALID_REQUEST","Invalid reverse coordinate")
    template=p.get("template","bound")
    require(template in ("utf8","utf16le","utf16be","fixed","bound"),
            "FUNCTION_INVALID","Unknown F template")
    c.execute("INSERT INTO f_parent VALUES(?,?,?,?,?,?,?,?,?,0)",
              (sid,r["request_id"],r["trace_id"],digest(r),p["storage_id"],name,
               p["format_ref"],template,expiry))

def live_parent(c,sid,rid,trace):
    row=c.execute("SELECT trace,digest,storage,resource,format_ref,template,expiry,issued FROM f_parent WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    require(row and row[0]==trace and row[6]>time.time(),
            "ACCESS_DENIED","F parent missing, expired or scope mismatch")
    accepted=c.execute("SELECT trace,operation FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    require(accepted and accepted[0]==trace and accepted[1] in ALL_F_OPS,
            "ACCESS_DENIED","F parent not accepted")
    return row

def issue(c,p,sid,session_row):
    parent=p.get("parent")
    require(isinstance(parent,dict) and parent.get("target")=="F" and
            parent.get("operation") in F_OPS,"ACCESS_DENIED","Invalid F parent")
    a=parent.get("auth")
    require(isinstance(a,dict) and a.get("session_id")==sid and valid_mac(session_row[1],{"session_id":sid,"request":unsigned(parent)},a.get("tag")),"ACCESS_DENIED","Parent authentication mismatch")
    r=live_parent(c,sid,parent.get("request_id"),parent.get("trace_id"))
    require(digest(parent)==r[1],"ACCESS_DENIED","Parent scope mismatch")
    stream=p.get("stream",False)
    require(type(stream) is bool and (not stream or parent["operation"] in (PARENT_OP,INDEX_BUILD,INDEX_LOCATE)),"ACCESS_DENIED","Stream delegation not allowed")
    data=p.get("include_data")
    require(parent["operation"] not in (PARENT_OP,)+INDEX_OPS or data is False,"ACCESS_DENIED","Range operation cannot request JSON data")
    require(type(data) is bool and (not data or r[5]!="fixed"),
            "ACCESS_DENIED","Payload mode not delegated")
    expected=p.get("expected_revision")
    require(expected is None or isinstance(expected,str) and len(expected)==64,
            "INVALID_REQUEST","Invalid revision")
    require(not data or expected is not None,"INVALID_REQUEST","Data read requires pinned revision")
    require(r[7]<MAX_CHILDREN,"RESOURCE_LIMIT","F delegation count exhausted")
    payload=dict(storage_id=r[2],resource=r[3],format_ref=r[4],expected_revision=expected)
    if stream:
        require(expected is not None and not data,"INVALID_REQUEST","Stream requires pinned revision")
        scope=parent["payload"]
        if parent["operation"]==INDEX_LOCATE:
            off,n=p.get("range_offset"),p.get("range_length")
            require(valid_range(off,n) and 0<n<=INDEX_WINDOW,"OUT_OF_BOUNDS","Index lookup window exceeds scope")
            if scope["direction"]=="calculate": require(off<=scope["address"]<off+n,"ACCESS_DENIED","Index window must contain signed address")
        else:
            off,n=scope["offset"],scope["length"]
            require("range_offset" not in p and "range_length" not in p,"ACCESS_DENIED","Signed range cannot be overridden")
        require(valid_range(off,n),"OUT_OF_BOUNDS","Invalid signed range")
        payload.update(offset=off,length=n,data_plane="handle")
    else: payload["include_data"]=data
    child=request("G",STREAM_OP if stream else G_OP,payload,parent["trace_id"])
    child["delegation"]={"parent":parent["request_id"]}
    child["auth"]={"session_id":sid,"tag":mac(session_row[1],{"session_id":sid,"request":child})}
    c.execute("INSERT INTO f_child VALUES(?,?,?,?,?,?)",
              (sid,child["request_id"],parent["request_id"],child["trace_id"],digest(child),r[6]))
    c.execute("UPDATE f_parent SET issued=issued+1 WHERE sid=? AND rid=?",(sid,parent["request_id"]))
    return {"request":child}

def child_admit(c,r,sid):
    require(r["target"]=="G" and r["operation"] in (G_OP,STREAM_OP),
            "ACCESS_DENIED","Delegated operation not allowed")
    row=c.execute("SELECT parent,trace,digest,expiry FROM f_child WHERE sid=? AND rid=?",(sid,r["request_id"])).fetchone()
    require(row and row[1]==r["trace_id"] and row[2]==digest(r) and row[3]>time.time()
            and r.get("delegation")=={"parent":row[0]},
            "ACCESS_DENIED","Missing or invalid F delegation")
    live_parent(c,sid,row[0],row[1])
    return row[3]

def check_scope(c,sid,rid,trace,needed):
    child=c.execute("SELECT parent,trace,expiry FROM f_child WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    if child:
        require(needed & ~8 == 0 and child[1]==trace and child[2]>time.time(),
                "ACCESS_DENIED","Delegated permission or lease denied")
        live_parent(c,sid,child[0],trace)
    elif c.execute("SELECT 1 FROM f_parent WHERE sid=? AND rid=?",(sid,rid)).fetchone():
        live_parent(c,sid,rid,trace)
        op=c.execute("SELECT operation FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone()[0]
        require(needed & ~need_for(op) == 0,"ACCESS_DENIED","F operation permission exceeded")
