"""Signed managed metadata and range calibration, no text or mutation permit."""
import time,datetime,json
from contextlib import contextmanager
from common import require,Fault
from security_wire import mask
from linker.abc_wire import exact
from linker.managed_coordinate import validate,VERSION,TOKEN
from .abc_admission import authenticate
from .security import schema
from .managed_owner import location,grant,load
from .abc_beta import AuthorityStore
from . import b_policy,b_segment_policy,session_activity_task as activity,trlog_store
from plugins.F.managed_tree import Tree
from plugins.G.managed_nodes import Port
from plugins.B.tasks.B_T006 import evaluate
def dispatch(c,r,root,authority_db):
    exact(r["payload"],("request",));parent=r["payload"]["request"]
    require(type(parent) is dict and parent.get("target")=="C" and parent.get("operation")=="managed.calibrate" and parent.get("trace_id")==r["trace_id"],"ACCESS_DENIED","Exact signed C parent required")
    p=validate(parent["payload"]);schema(c)
    with c:
        c.execute("BEGIN IMMEDIATE");pol=load(c)
        require(pol.get("abc_managed_enabled") is True,"FEATURE_DISABLED","Managed storage not enabled")
        sid,rid,trace,row,env=authenticate(c,parent,pol)
        cap=mask(row[2])&mask(pol["max_rwxd"])
        require(cap&8,"ACCESS_DENIED","Managed calibration requires R")
        b_policy.effective(pol,"C","managed.calibrate",cap,8,parent)
        b_policy.effective(pol,"MainCore","abc.execute",cap,8,parent)
        local=grant(pol,p["S"],p["F"],row[0],cap)
        require(mask(local[0])&8,"ACCESS_DENIED","Managed metadata requires resource R")
        require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","Calibration request already used")
        require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<4096,"RESOURCE_LIMIT","Session request quota")
        activity.consume(c,sid)
        c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,parent["operation"],row[3]))
    path=location(root,pol)
    require((path/"managed-unified-fixture.sqlite3").is_file() and (path/"authority.key").is_file(),"NOT_INITIALIZED","Managed store unavailable")
    key=(path/"authority.key").read_bytes();require(len(key)==32,"INVALID_CONFIG","Managed key invalid")
    store=AuthorityStore(path,key)
    store.segment_guard=b_segment_policy.Guard(pol,parent,p["S"],p["F"])
    with store.db(True) as db:
        m=store._get(db,p["S"],p["F"]);require(m is not None,"MAPPING_UNAVAILABLE","Managed resource missing")
        require("expected_revision" not in p or p["expected_revision"]==m["V"],"VERSION_CONFLICT","Current managed revision differs")
        if "start" in p:
            require(p["end"]<=m["size"],"OUT_OF_BOUNDS","Range outside managed resource")
            rows=Tree(Port(db,readonly=True)).spans(m["root"],p["start"],p["end"])
            store._check(db,p["S"],p["F"],rows,"1000",local[0],row[0],evaluate)
        # Authority lock retained through read-only result preparation and audit.
        cc=authority_db()
        try:
            with cc:
                cc.execute("BEGIN IMMEDIATE");current=load(cc)
                require(current["policy_version"]==pol["policy_version"],"POLICY_CHANGED","Authority policy changed")
                authenticate(cc,parent,current)
                trlog_store.append(cc,[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="EC",plugin="C",task_id="C_T009",ec_id="managed.calibrate",phase="COMPLETE",status="success",code="OK",account=pol["principal"],ip=None,request_id=rid,trace_id=trace)])
                result={k:m[k] for k in ("S","F","V","I","P","size")}
                result.update(coordinate_version=VERSION,binding_token=TOKEN,metadata_authorized=True,range_verified="start" in p,mutation_authorized=False)
                if "start" in p:
                    result["range"]={k:dict(S=m["S"],F=m["F"],L=1,W=p[k]+1,V=m["V"]) for k in ("start","end")}
        finally:cc.close()
    return result
