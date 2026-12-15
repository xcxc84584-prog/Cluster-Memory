"""CLI orchestration only: C geometry followed by an independent signed G W request.
No locator output is a mutation permit. G independently checks V, SHA and policy.
"""
import base64,secrets,os
from common import require,call
from linker.c_locator_wire import point
from linker.b_policy_wire import hex_value

def execute(p,raw,session):
    require(os.name=="nt","UNSUPPORTED_PLATFORM","Integrated C/F/G coordinate patch requires Windows")
    require(type(raw) in (bytes,dict),"RESOURCE_LIMIT","Bounded binary stdin required")
    start,end=point(p["start_coordinate"]),point(p["end_coordinate"])
    require(all(start[k]==end[k] for k in ("S","F","V")) and start["S"]==p["storage_id"],
            "INVALID_REQUEST","Both endpoints must name the same pinned resource")
    require((start["L"],start["W"])<=(end["L"],end["W"]),"INVALID_REQUEST","Reversed coordinate range")
    hex_value(p["expected_sha256"],64);hex_value(p["binding_token"],64)
    trace=secrets.token_hex(16)
    scope={k:p[k] for k in ("storage_id","resource","format_ref","coordinate_version","binding_token")}
    scope["expected_revision"]=start["V"]
    def reverse(q):
        out=call("C","locate.reverse",dict(scope,coordinate=q),trace,session=session)
        require(out["location_verified"] is True and out["mutation_authorized"] is False and
                out["coordinate"]==q and out["revision"]==q["V"] and out["binding_token"]==p["binding_token"],
                "PROTOCOL_ERROR","C geometry reply mismatch")
        return out["address"]
    a=reverse(start);z=reverse(end)
    require(0<=a<=z,"OUT_OF_BOUNDS","Invalid bounded range")
    result=call("G","native.patch",dict(storage_id=p["storage_id"],resource=p["resource"],offset=a,length=z-a,
                expected_revision=start["V"],expected_sha256=p["expected_sha256"],
                data=raw if isinstance(raw,dict) else base64.b64encode(raw).decode("ascii")),trace,session=session)
    return dict(result,trace_id=trace,geometry=dict(start=start,end=end,offset=a,length=z-a),
                geometry_authorization="READ_VERIFIED",write_authority="G")
