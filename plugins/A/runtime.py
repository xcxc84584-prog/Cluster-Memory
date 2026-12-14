"""A shared metadata task runtime. No authority or filesystem access."""
import datetime,time,hashlib,base64,binascii,getpass
from common import require,Fault,call
from linker.abc_wire import exact
from linker.error_contract import envelope
from security_wire import canonical
from .tasks.A_T001 import execute as structural
LIMIT=1<<20
MAX_REPLY=1_800_000
OPS=("CREATE","INSERT","READ","UPDATE","DELETE")
def at(r,task,phase,code,field=None):
    d=envelope(code,r);loc=d["location"];loc.update(task=task,phase=phase,precision="task")
    if field is not None:loc.update(field=field,precision="field")
    return d
def failure(r,task,phase,e,field=None):
    return Fault(e.code,str(e),at(r,task,phase,e.code,field))
def check(r,task,ok,code,msg,field):
    if not ok:raise Fault(code,msg,at(r,task,"AE",code,field))
def payload_bytes(r,task,p):
    value=p.get("data","")
    check(r,task,type(value) is str and len(value)<=((LIMIT+2)//3)*4,"RESOURCE_LIMIT","Inline payload exceeds 1 MiB budget","data")
    try:data=base64.b64decode(value,validate=True)
    except (ValueError,binascii.Error):raise Fault("INVALID_REQUEST","Data must be valid base64",at(r,task,"AE","INVALID_REQUEST","data"))
    check(r,task,len(data)<=LIMIT,"RESOURCE_LIMIT","Inline payload exceeds 1 MiB budget","data")
    return data
def normalized(r,task,body):
    exact(body,("command",),("data",))
    raw=body["command"]
    check(r,task,type(raw) is dict and raw.get("operation") in OPS,"UNSUPPORTED_OPERATION","A public preparation supports CRUD only","command.operation")
    cmd=structural(raw)["command"]
    data=payload_bytes(r,task,body);ref=cmd.get("data_ref")
    if ref is not None:
        check(r,task,int(ref["bytes"])==len(data),"HASH_MISMATCH","Payload length differs from data reference","command.data_ref.bytes")
        check(r,task,ref["sha256"]==hashlib.sha256(data).hexdigest(),"HASH_MISMATCH","Payload digest differs from data reference","command.data_ref.sha256")
        if ref["encoding"]!="binary":
            try:data.decode({"utf8":"utf-8","utf16le":"utf-16-le","utf16be":"utf-16-be"}[ref["encoding"]],errors="strict")
            except UnicodeError:raise Fault("INVALID_REQUEST","Payload does not match declared encoding",at(r,task,"AE","INVALID_REQUEST","command.data_ref.encoding"))
    else:check(r,task,not data,"INVALID_REQUEST","Unexpected payload without data reference","data")
    request={"command":cmd}
    if ref is not None:request["data"]=base64.b64encode(data).decode("ascii")
    result=dict(contract="abc-command/2",request=request,command_fingerprint=hashlib.sha256(canonical(cmd)).hexdigest(),
        executed=False,authorization="NOT_EVALUATED",commit_authorized=False)
    check(r,task,len(canonical(result))<=MAX_REPLY,"RESOURCE_LIMIT","Prepared command exceeds control frame budget","command")
    return result
def CP(r):
    require(type(r["payload"]) is dict,"INVALID_REQUEST","Expected command object")
    return r["payload"]
def VU(r):
    # No source IO or authority operation is performed. Never accept a grant.
    require(r["target"]=="A" and "auth" not in r and "delegation" not in r,
            "ACCESS_DENIED","A preparation accepts structural requests only")
def TrLog(r,task,phase,status,code,start):
    event=dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),type="EC" if status=="success" else "ERROR",
        plugin="A",task_id=task,ec_id=r["operation"],phase=phase,status=status,code=code,account=getpass.getuser(),ip=None,
        request_id=r["request_id"],trace_id=r["trace_id"],duration_ms=round((time.perf_counter()-start)*1000,3))
    try:call("MainCore","log.append",{"events":[event]},r["trace_id"]);return "SAVED"
    except Fault as e:return e.code
def run(r,task,cp,vu,ae,trlog):
    start=time.perf_counter();phase="CP"
    try:
        p=cp(r);phase="VU";vu(r);phase="AE";result=ae(r,p)
    except Fault as e:
        trlog(r,task,phase,"error",e.code,start)
        if e.detail is not None:raise
        raise failure(r,task,phase,e) from e
    except (TypeError,ValueError,KeyError,RecursionError) as e:
        trlog(r,task,phase,"error","INVALID_REQUEST",start)
        raise failure(r,task,phase,Fault("INVALID_REQUEST","Invalid command structure")) from e
    result["audit_state"]=trlog(r,task,"COMPLETE","success","OK",start)
    return result
