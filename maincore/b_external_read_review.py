"""MainCore-owned pending/approved/consumed external read reviews.

The approval applies to the next identical signed DD read in the same session,
at the same canonical path and observed file metadata. Not a general permit.
All transitions occur in the caller's MainCore write transaction.
"""
import datetime,json,secrets,time
from pathlib import Path
from common import require,Fault
from security_wire import canonical,valid_mac,unsigned,mask
from linker.external_policy_wire import select
from linker.external_read_review_wire import digest,identity,direct,owner_body,TTL,MAX_PENDING
from linker.b_policy_wire import permission
from . import b_policy,trlog_store

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS external_read_attempt(
        sid TEXT NOT NULL,rid TEXT NOT NULL,digest TEXT NOT NULL,expires REAL NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(sid,rid))""")
    c.execute("""CREATE TABLE IF NOT EXISTS external_read_review(
        id TEXT PRIMARY KEY,sid TEXT NOT NULL,version INTEGER NOT NULL,
        scope TEXT NOT NULL,body TEXT NOT NULL,expires REAL NOT NULL,state TEXT NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS external_read_review_scope ON external_read_review(sid,version,scope,state)")

def prune(c,now,version):
    c.execute("DELETE FROM external_read_attempt WHERE expires<=?",(now,))
    c.execute("""DELETE FROM external_read_review WHERE expires<=? OR version<>?
        OR sid IN (SELECT sid FROM sessions WHERE revoked<>0 OR expires<=?)""",(now,version,now))

def admit(c,r,pol,sid,expires):
    if r["target"]!="G" or r["operation"]!="native.read" or "b_external_rules" not in pol:return
    if not any(row["permission"]=="1000_allow" for row in pol["b_external_rules"]):return
    schema(c);prune(c,time.time(),pol["policy_version"])
    require(c.execute("SELECT COUNT(*) FROM external_read_attempt").fetchone()[0]<8192,
            "RESOURCE_LIMIT","External read admission queue full")
    c.execute("INSERT INTO external_read_attempt(sid,rid,digest,expires) VALUES(?,?,?,?)",
              (sid,r["request_id"],digest(r),expires))

def audit(c,pol,r,event,review_id):
    trlog_store.append(c,[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        type="USER_OPERATION" if event in ("approved","denied") else "EC",
        plugin="B",task_id="B_T018" if event in ("approved","denied") else "B_T017",ec_id="external.read.review",phase=event.upper(),
        status="success",code="OK",account=pol["principal"],ip=None,
        request_id=r["request_id"],trace_id=r["trace_id"],review_id=review_id,
        policy_version=pol["policy_version"])])

def verify_path(pol,path,key):
    require(type(path) is str and 1<=len(path)<=4096,"INVALID_RESOURCE","Canonical local path required")
    try:
        p=Path(path).resolve(strict=True)
        require(str(p)==path and any(p.is_relative_to(Path(root)) for root in pol["roots"]),
                "ACCESS_DENIED","Resource outside exact authorized roots")
        require(identity(p.stat())==key,"REVISION_CHANGED","File metadata changed before approval")
    except OSError as exc:raise Fault("SOURCE_NOT_FOUND","External resource unavailable") from exc
    row=select(pol.get("b_external_rules",[]),p)
    a,h=permission(row["permission"]) if row else (0,0)
    require(h&8 and not a&8,"ACCESS_DENIED","Exact resource is not in R_allow mode")

def agent(c,p,pol,now):
    from .security import session,hexstr
    require(set(p)=={"request","path","identity"},"INVALID_REQUEST","Exact read review request required")
    r=p["request"]
    require(type(r) is dict and r.get("target")=="G" and r.get("operation")=="native.read"
            and "delegation" not in r and type(r.get("auth")) is dict,
            "ACCESS_DENIED","Direct signed G read required")
    a=r["auth"];sid=hexstr(a.get("session_id"),32);row,_=session(c,sid,pol)
    require(pol.get("diagnostic") is True and mask(row[2])&mask(pol["max_rwxd"])&8,
            "ACCESS_DENIED","Diagnostic read and R session required")
    require(valid_mac(row[1],{"session_id":sid,"request":unsigned(r)},a.get("tag")),
            "INVALID_MAC","Signed read authentication failed")
    rid=hexstr(r.get("request_id"),32);trace=hexstr(r.get("trace_id"),32)
    schema(c);prune(c,now,pol["policy_version"])
    attempt=c.execute("SELECT digest,used,expires FROM external_read_attempt WHERE sid=? AND rid=?",(sid,rid)).fetchone()
    require(attempt and attempt[0]==digest(r) and not attempt[1] and attempt[2]>now,
            "REPLAY_DENIED","Read review requires a fresh exact admitted request")
    b_policy.checkpoint(c,pol,sid,rid,trace,"native.read",8,r)
    offset,length=direct(r["payload"],pol["max_read_bytes"])
    verify_path(pol,p["path"],p["identity"])
    c.execute("UPDATE external_read_attempt SET used=1 WHERE sid=? AND rid=?",(sid,rid))
    body=dict(session_id=sid,policy_version=pol["policy_version"],operation="G.native.read",
              payload=r["payload"],path=p["path"],identity=p["identity"],offset=offset,length=length)
    scope=digest(body)
    existing=c.execute("""SELECT id,state FROM external_read_review
        WHERE sid=? AND version=? AND scope=? AND state IN ('pending','approved','denied')
        ORDER BY expires DESC LIMIT 1""",(sid,pol["policy_version"],scope)).fetchone()
    if existing:
        review_id,state=existing
        if state=="approved":
            c.execute("UPDATE external_read_review SET state='consumed' WHERE id=? AND state='approved'",(review_id,))
            audit(c,pol,r,"consumed",review_id)
            return dict(state="consumed",review_id=review_id)
        return dict(state=state,review_id=review_id)
    require(c.execute("SELECT COUNT(*) FROM external_read_review").fetchone()[0]<MAX_PENDING,
            "RESOURCE_LIMIT","Read review queue full; wait for expired reviews to clear")
    review_id=secrets.token_hex(16);expires=min(now+TTL,row[3])
    c.execute("INSERT INTO external_read_review VALUES(?,?,?,?,?,?,?)",
        (review_id,sid,pol["policy_version"],scope,canonical(body).decode("ascii"),expires,"pending"))
    audit(c,pol,r,"pending",review_id)
    return dict(state="pending",review_id=review_id)

def owner(c,r,pol):
    from .security import session,schema as security_schema
    action={"b.read-review.list":"list","b.read-review.decide":"decide"}.get(r["operation"])
    require(action and "auth" not in r and "delegation" not in r,"ACCESS_DENIED","Owner signature required")
    body=owner_body(r["payload"],action)
    security_schema(c);c.execute("BEGIN IMMEDIATE")
    pol=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
    require(pol.get("b_owner_public_key") and body["state_id"]==pol.get("b_state_id"),
            "ACCESS_DENIED","Owner state mismatch")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(pol["b_owner_public_key"])).verify(
        bytes.fromhex(r["payload"]["signature"]),canonical(body))
    except Exception as exc:raise Fault("INVALID_SIGNATURE","Owner review signature invalid") from exc
    require(body["expected_policy_version"]==pol["policy_version"],"POLICY_CHANGED","Refresh review")
    now=time.time();schema(c);prune(c,now,pol["policy_version"])
    if action=="list":
        out=[]
        for rid,sid,scope,raw,expires,state in c.execute(
                "SELECT id,sid,scope,body,expires,state FROM external_read_review WHERE state='pending' ORDER BY expires"):
            try:session(c,sid,pol)
            except Fault:continue
            item=json.loads(raw)
            # Show exact path and request, but no session secret or authentication tag.
            item["session_id"]=digest(sid)[:16]
            out.append(dict(review_id=rid,digest=scope,expires=expires,state=state,request=item))
        return dict(reviews=out,policy_version=pol["policy_version"])
    review_id=body["review_id"]
    item=c.execute("SELECT sid,scope,body,expires,state FROM external_read_review WHERE id=?",(review_id,)).fetchone()
    require(item and item[3]>now and item[4]=="pending","PERMIT_EXPIRED","Review expired or already decided")
    require(item[1]==body["digest"],"ACCESS_DENIED","Review digest mismatch")
    session(c,item[0],pol)
    if body["decision"]=="approve":
        request=json.loads(item[2]);verify_path(pol,request["path"],request["identity"])
    state="approved" if body["decision"]=="approve" else "denied"
    c.execute("UPDATE external_read_review SET state=? WHERE id=?",(state,review_id))
    audit(c,pol,r,state,review_id)
    return dict(review_id=review_id,state=state,expires=item[3])
