"""CP/VU and TrLog for metadata-only operations."""
import datetime as dt,getpass,time,os,sys
from common import call,require,Fault
from . import registry as reg,guidance

KEYS={"list":{"prefix","after","limit"},"describe":{"command"},"history":{"command","after","limit"},
      "changes":{"since","limit"},"examples":{"command"},"explain":{"code"},"component":{"component"},
      "capabilities":set(),"doctor":set(),"diff":{"command","from_revision","to_revision"},
      "check":{"command","fingerprint"},"resolve":{"command"},"snapshot":set(),"errors":{"prefix","after","limit"}}
def CP(r):
    op=r["operation"];p=r["payload"]
    require(op in KEYS and set(p)<=KEYS[op],"INVALID_REQUEST","Unknown help parameter")
    mandatory={"describe":"command","history":"command","examples":"command","explain":"code","component":"component"}
    mandatory.update(diff="command",check="command",resolve="command")
    require(op not in mandatory or mandatory[op] in p,"INVALID_REQUEST","Missing help parameter")
    require(op!="diff" or "from_revision" in p,"INVALID_REQUEST","Missing from_revision")
    require(op!="check" or "fingerprint" in p,"INVALID_REQUEST","Missing fingerprint")
    return p
def VU(r):
    require(r["target"]=="CLIHelp" and r["operation"] in KEYS and "auth" not in r,
        "ACCESS_DENIED","Only public metadata requests are supported")
    return "metadata-only"
def TrLog(r,status,elapsed,code):
    event=dict(timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),type="EC" if status=="success" else "ERROR",
        plugin="CLIHelp",task_id="CLIHELP-"+r["operation"].upper(),request_id=r["request_id"],trace_id=r["trace_id"],
        account=getpass.getuser(),ip=None,status=status,code=code,duration_ms=round(elapsed*1000,3))
    try:call("MainCore","log.append",{"events":[event]},r["trace_id"]);return "SAVED"
    except Fault as e:return e.code
def run(r,AE,cp,vu,trlog):
    t=time.perf_counter()
    try:
        p=cp(r);vu(r);out=AE(r,p)
    except Fault as e:
        trlog(r,"error",time.perf_counter()-t,e.code);raise
    out["audit_state"]=trlog(r,"success",time.perf_counter()-t,"OK")
    return out

def catalog(r,fn):
    with reg.db() as c:
        # Serialize observation before fetching, so a slow older snapshot cannot overwrite a newer observation.
        c.execute("BEGIN IMMEDIATE")
        snapshot=call("CLIManifest","catalog.snapshot",{},r["trace_id"])
        cursor=reg.sync(c,snapshot)
        # Commit observation even if describe reports a removed command.
        c.commit()
        out=fn(c)
        return dict(out,catalog_revision=cursor,history_scope="observed_local_installation")

def capabilities(r,p):
    snapshot=call("CLIManifest","catalog.snapshot",{},r["trace_id"])
    out={"components":snapshot["components"],"command_count":len(snapshot["commands"]),
        "metadata_only":True,"authorization_granted":False,"transport":"oneshot"}
    try:
        policy=call("MainCore","policy.get",{},r["trace_id"])
        out["initialized"]=True;out["owner_flags"]={k:policy.get(k) is True for k in ("diagnostic","activity_certificates","maintenance_enabled","abc_beta_enabled","abc_managed_enabled","external_lists_enabled","locator_enabled","index_management_enabled")}
    except Fault as e:out.update(initialized=False if e.code=="NOT_INITIALIZED" else None,policy_status=e.code)
    return out
def doctor(r,p):
    import importlib.util
    out=capabilities(r,p)
    out.update(python_version=".".join(map(str,sys.version_info[:3])),platform=sys.platform,
        crypto_installed=importlib.util.find_spec("cryptography") is not None,
        note="Metadata diagnostics only; no native ABI, disk, session, or business operation test")
    return out
