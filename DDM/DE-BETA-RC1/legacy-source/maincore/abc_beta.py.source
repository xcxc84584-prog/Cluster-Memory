"""Opt-in trusted-local ABC beta bridge. No client-supplied grant or key.
MainCore admission and final commit fence are authoritative; FG remains separate.
Only explicitly pre-provisioned beta resources/sessions can be used.
"""
import base64,binascii,json,time,hashlib
from contextlib import contextmanager,ExitStack
from common import require
from linker.abc_wire import exact,MAX_FRAME
from linker.abc_permit_fixture import verify
from linker.managed_wire import digest,number
from linker.abc_fast_channel import resource
from linker.abc_apm_fixture import run
from linker.abc_snapshot_pipeline import SnapshotStore,Pipeline
from security_wire import mask
from .security import schema,session
from .abc_admission import authenticate
from .de_managed_binding import check_raw
from plugins.A.tasks.A_T001 import execute as normalize
NEED={"CREATE":4,"INSERT":4,"READ":8,"UPDATE":5,"DELETE":1}
LIMIT=1<<20
SESSION_REQUEST_LIMIT=4096
class AuthorityStore(SnapshotStore):
    def __init__(self,root,key):
        self.fence=None;self.fg_guard=None
        super().__init__(root,key)
    @contextmanager
    def db(self,write=False):
        # Enter authority fence after private preparation, retain it through
        # actual FG COMMIT. No authority writer lock held while waiting for FG.
        with ExitStack() as hold:
            with super().db(write) as c:
                yield c
                if write and self.fg_guard is not None:self.fg_guard(c)
                if write and self.fence is not None:hold.enter_context(self.fence())
def execute(c,r,pol,root,authority_db,*,_de_guard=None,_fg_guard=None,_origin_evidence=False):
    require(pol.get("abc_beta_enabled") is True,"FEATURE_DISABLED","ABC beta not enabled by owner")
    require((r.get("target"),r.get("operation"))==("MainCore","abc.execute"),"ACCESS_DENIED","ABC beta route")
    require(type(r.get("auth")) is dict,"AUTH_REQUIRED","ABC signed session required")
    p=r["payload"];exact(p,("command",),("data",))
    raw=p["command"];require(type(raw) is dict and raw.get("operation") in NEED,"UNSUPPORTED_OPERATION","ABC beta CRUD only")
    s,f=resource(raw);op=raw["operation"];need=NEED[op]
    require(not _origin_evidence or (_de_guard is not None and op=="READ"),"ACCESS_DENIED","Internal source evidence only")
    require(type(p.get("data","")) is str and len(p.get("data",""))<=((LIMIT+2)//3)*4,"RESOURCE_LIMIT","Beta transport payload")
    try:data=base64.b64decode(p.get("data",""),validate=True)
    except (ValueError,binascii.Error):require(False,"INVALID_REQUEST","Invalid base64 data")
    require(len(data)<=LIMIT and (op not in ("READ","DELETE") or not data),"RESOURCE_LIMIT","Beta payload")
    # Isolated beta store and key must already exist; never create from agent request.
    root=root/"abc-beta"
    schema(c)
    with c:
        c.execute("BEGIN IMMEDIATE")
        current=c.execute("SELECT val FROM policy WHERE key=\x27active\x27").fetchone()
        require(current is not None,"POLICY_CHANGED","Authority unavailable")
        live=json.loads(current[0])
        require(live.get("abc_beta_enabled") is True and live["policy_version"]==pol["policy_version"],"POLICY_CHANGED","Beta policy changed")
        sid,rid,trace,row,env=authenticate(c,r,live)
        check_raw(c,s,f,_de_guard)
        if _de_guard is not None:_de_guard(c,s,f)
        cap=mask(row[2])&mask(live["max_rwxd"])&0b1101
        require(cap&need==need,"ACCESS_DENIED","MainCore session ceiling")
        actor=row[0]
        require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","Request already accepted")
        require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<SESSION_REQUEST_LIMIT,"RESOURCE_LIMIT","Session request quota")
        c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,r["operation"],row[3]))
        expires=min(row[3],time.time()+30)
    require(root.is_dir() and (root/"managed-unified-fixture.sqlite3").is_file() and (root/"authority.key").is_file(),"NOT_INITIALIZED","Owner must provision beta store")
    key=(root/"authority.key").read_bytes();require(len(key)==32,"INVALID_CONFIG","Beta authority key")
    def check_authority(cc):
        current=cc.execute("SELECT val FROM policy WHERE key='active'").fetchone()
        require(current is not None,"POLICY_CHANGED","Authority unavailable")
        live=json.loads(current[0])
        require(live.get("abc_beta_enabled") is True and live["policy_version"]==pol["policy_version"],"POLICY_CHANGED","Beta policy changed")
        _,_,_,rr,ee=authenticate(cc,r,live)
        check_raw(cc,s,f,_de_guard)
        if _de_guard is not None:_de_guard(cc,s,f)
        accepted=cc.execute("SELECT trace,operation FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone()
        require(accepted==(trace,r["operation"]),"ACCESS_DENIED","Authority receipt missing")
        require(rr[0]==actor and ee[1]==env[1] and mask(rr[2])&mask(live["max_rwxd"])&0b1101&need==need,"ACCESS_DENIED","Authority changed")
        require(time.time()<expires,"PERMIT_EXPIRED","Authority deadline")
    @contextmanager
    def fence():
        cc=authority_db()
        try:
            with cc:
                cc.execute("BEGIN IMMEDIATE");check_authority(cc)
                yield
        finally:cc.close()
    store=AuthorityStore(root,key)
    # Explicit FG session/resource grant; no automatic enrollment by this route.
    with store.db() as conn:
        local=store._session(conn,s,f,actor,sid)
        require(mask(local[0])&~cap==0,"ACCESS_DENIED","FG grant exceeds MainCore session")
    # Reject malformed or mismatched payloads before reserving global tickets.
    command=normalize(raw)["command"];ref=command.get("data_ref")
    if ref is not None:
        require(op in ("CREATE","INSERT","UPDATE") and number(ref["bytes"])==len(data) and ref["sha256"]==hashlib.sha256(data).hexdigest(),"HASH_MISMATCH","Beta payload binding")
    else:require(not data,"INVALID_REQUEST","Unexpected payload")
    store.fence=fence;store.fg_guard=_fg_guard;store._snapshot_read_limit=LIMIT;store._snapshot_origin_evidence=_origin_evidence
    now=int(time.time());expires=min(expires,now+30)
    token=store.fixture_request(actor,sid,raw,now)
    # Never let a caller self-attest generated provenance.
    proof=store.fixture_source(actor,sid,raw,data,"external",now) if data else None
    with Pipeline(store,root,parallel=1,capacity=2,per_key=2,cache=False) as pipe:
        result=pipe.submit(actor,sid,raw,token,data,proof).result()
    if result.get("status")=="READ":
        require(len(result["data"])<=LIMIT,"RESOURCE_LIMIT","Beta response budget")
        result=dict(result,data=base64.b64encode(result["data"]).decode("ascii"),encoding="base64")
    return result
