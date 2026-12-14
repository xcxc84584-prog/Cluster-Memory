"""F stage-three worker: persistent registry and oneshot Linker."""
import base64, json, os, subprocess, sys, time, datetime
from dataclasses import asdict
from common import ROOT, call, require, Fault, read_req, reply, emit
from .registry import Registry, FError, COORD_TEXT, COORD_FIXED
from .engine import Engine, Snapshot, Coordinate
from . import persistent
from .indexed import batch as run_batch, MAX_BATCH
from .range_stream import verify as verify_range
from f_limits import PARENT_OP,valid_range,INDEX_OPS
from .paged import operation as index_operation

def child_call(r,sid,include_data,expected=None):
    child=call("MainCore","auth.delegate",dict(session_id=sid,parent=r,
               include_data=include_data,expected_revision=expected),r["trace_id"])["request"]
    try:
        p=subprocess.run([sys.executable,"-m","linker"],input=json.dumps(child),
                         text=True,encoding="utf-8",capture_output=True,cwd=ROOT,timeout=30)
        rep=json.loads(p.stdout)
    except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
        raise Fault("LINKER_UNAVAILABLE","Delegated G request failed") from exc
    require(rep.get("request_id")==child["request_id"] and rep.get("trace_id")==child["trace_id"],
            "PROTOCOL_ERROR","Delegated reply mismatch")
    if rep.get("status")!="success":
        from linker.error_contract import from_response
        code=rep.get("code","INTERNAL_ERROR")
        raise Fault(code,rep.get("message","G failed"),from_response(code,rep.get("error"),child))
    return rep["result"]

def dispatch(r):
    require(os.environ.get("CM_TRANSPORT","oneshot")=="oneshot","UNSUPPORTED_TRANSPORT","F stage two requires oneshot")
    grant=call("MainCore","auth.validate",{"request":r},r["trace_id"])
    sid=grant["session_id"]; start=time.perf_counter(); status="error"; code="INTERNAL_ERROR"
    need="1100" if r["operation"] in persistent.WRITE_OPS else "1000"
    def checkpoint():
        require(time.time()<grant["expires"],"SESSION_EXPIRED","F parent lease expired")
        proof=call("MainCore","auth.check",dict(session_id=sid,request_id=r["request_id"],
                   trace_id=r["trace_id"],operation=r["operation"],rwxd=need),r["trace_id"])
        require(proof["tecc"]==grant["tecc"] and proof["policy_version"]==grant["policy_version"],
                "ACCESS_DENIED","F authorization changed")
    try:
        p=r["payload"]; op=r["operation"]
        if op=="de.binding":
            from .de_binding_task import execute
            result=execute(r,checkpoint)
            status="success";code="OK";return result
        if op in persistent.ALL_OPS:
            result=persistent.operation(op,p,checkpoint)
            status="success"; code="OK"; return result
        if op in INDEX_OPS:
            checkpoint(); g=child_call(r,sid,False)
            result=index_operation(r,sid,g,checkpoint)
            status="success"; code="OK"; return result
        if op==PARENT_OP:
            require(set(p)<={"storage_id","resource","format_ref","offset","length"} and valid_range(p.get("offset"),p.get("length")),"OUT_OF_BOUNDS","Invalid F range")
            checkpoint(); g=child_call(r,sid,False)
            result=verify_range(r,sid,g,checkpoint)
            status="success"; code="OK"; return result
        require(op in ("calculate","reverse","batch"),"UNSUPPORTED_OPERATION","Unknown F operation")
        keys={"storage_id","resource","format_ref","template","row_bytes","word_bytes","address","coordinate","coordinate_version","binding_token","direction","items","workers"}
        require(set(p)<=keys,"INVALID_REQUEST","Unknown F payload key")
        if op=="batch":
            require(p.get("direction") in ("calculate","reverse") and type(p.get("items")) is list and 0<len(p["items"])<=MAX_BATCH and type(p.get("workers",1)) is int and p.get("workers",1) in (1,2) and "address" not in p and "coordinate" not in p,"INVALID_REQUEST","Invalid batch input")
        else:
            require(not any(k in p for k in ("direction","items","workers")),"INVALID_REQUEST","Unexpected batch fields")
        direction=p["direction"] if op=="batch" else op
        checkpoint()
        kind=p.get("template","bound"); token=None; registry=Registry()
        if kind=="bound":
            require("row_bytes" not in p and "word_bytes" not in p,"INVALID_REQUEST","Bound functions do not accept layout overrides")
            f,token=persistent.resolve(p["format_ref"],p.get("coordinate_version")); kind=f.kind; cv=f.coordinate_version
            fn=registry.declare(asdict(f)).id
            if direction=="reverse": require(p.get("binding_token")==token,"VERSION_MISMATCH","Reverse requires current binding token")
            elif "binding_token" in p: require(p["binding_token"]==token,"VERSION_MISMATCH","Binding token mismatch")
        else:
            require("coordinate_version" not in p and "binding_token" not in p,"INVALID_REQUEST","Explicit template cannot use persistent binding options")
            cv=COORD_FIXED if kind=="fixed" else COORD_TEXT
        g=child_call(r,sid,False)
        if token is not None: pass
        elif kind=="fixed":
            f=registry.declare(dict(id="explicit-fixed@1.0.0",kind=kind,coordinate_version=cv,
                                    row_bytes=p.get("row_bytes"),word_bytes=p.get("word_bytes")))
            fn=f.id
        else:
            require("row_bytes" not in p and "word_bytes" not in p,"INVALID_REQUEST","Text layout has no fixed word parameters")
            fn=kind+"@1.0.0"
        registry.bind(g["format_ref"],fn,cv)
        if kind!="fixed":
            checkpoint()
            got=child_call(r,sid,True,g["revision"])
            require(all(got[k]==g[k] for k in ("storage_id","resource_id","format_ref","size","revision")),
                    "REVISION_CHANGED","Snapshot metadata changed")
            data=base64.b64decode(got["data"],validate=True)
        else: data=None
        snap=Snapshot(g["storage_id"],g["resource_id"],g["revision"],g["format_ref"],g["size"],data)
        engine=Engine(registry)
        if op=="batch":
            result=run_batch(engine,snap,cv,direction,p["items"],p.get("workers",1))
        elif op=="calculate":
            require("address" in p and "coordinate" not in p,"INVALID_REQUEST","Address required")
            result={"coordinate":asdict(engine.calculate(snap,cv,p["address"]))}
        else:
            coord=p.get("coordinate")
            require("address" not in p and isinstance(coord,dict) and set(coord)=={"S","F","L","W","V"},
                    "OUTPUT_SCHEMA_INVALID","Five coordinate fields required")
            result={"address":engine.reverse(snap,cv,Coordinate(**coord))}
        checkpoint()
        end=child_call(r,sid,False,g["revision"])
        require(all(end[k]==g[k] for k in ("storage_id","resource_id","format_ref","size","revision")),
                "REVISION_CHANGED","Resource changed before result publication")
        checkpoint()
        if token is not None:
            try: current=persistent.resolve(g["format_ref"],cv)[1]
            except FError as e: raise Fault("VERSION_MISMATCH","Persistent binding changed during request") from e
            require(current==token,"VERSION_MISMATCH","Persistent binding changed during request")
            result["binding_token"]=token
        status="success"; code="OK"
        return dict(result,coordinate_version=cv,format_ref=g["format_ref"],function_id=fn,
                    revision=g["revision"],size=g["size"])
    except FError as e:
        code=e.code; raise Fault(e.code,str(e)) from e
    except Fault as e:
        code=e.code; raise
    finally:
        call("MainCore","log.append",{"events":[dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
             type="PERFORMANCE" if status=="success" else "ERROR",plugin="F",operation=r["operation"],
             request_id=r["request_id"],trace_id=r["trace_id"],status=status,code=code,
             rwxd=need,duration_ms=round((time.perf_counter()-start)*1000,3))]},r["trace_id"])

if __name__=="__main__":
    r=read_req(); emit(reply(r,lambda:dispatch(r)))
