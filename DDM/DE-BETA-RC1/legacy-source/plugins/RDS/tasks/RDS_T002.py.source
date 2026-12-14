"""RDS_T002: pure difference delivery from server-verified data only.
Keep source geometry separate from delivery chunks. No client authority.
"""
import base64,hashlib
from copy import deepcopy
from common import require
from linker.managed_wire import digest
from linker.rds_origin_evidence import validate
from plugins.RDS.interval_oracle import difference,merge
from security_wire import canonical
from linker.abc_wire import MAX_FRAME
MAX_SPANS=4096

def CP(result,history):
    require(type(result) is dict and type(history) is dict,"INVALID_REQUEST","RDS input")
def VU(result,history):
    CP(result,history)
def AE(result,history):
    out=deepcopy(result);work=deepcopy(history);delta={};sent=0;skipped=0;chunks=0
    for row in out["items"]:
        for d in row["data"]:
            raw=base64.b64decode(d.pop("data"),validate=True);d.pop("encoding")
            e=d["origin_evidence"]
            require(hashlib.sha256(raw).hexdigest()==e["sha256"],"INTEGRITY_ERROR","RDS source hash")
            spans=validate(e["spans"],len(raw));offset=0;delivery=[]
            # Conservative: never suppress bytes across revision or policy change.
            for span in spans:
                a,b=int(span["start"]),int(span["end"]);origin=int(span["origin"])
                k=digest(["text",e["S"],e["F"],e["binding"],e["V"],e["I"],e["P"],origin])
                for x,y in difference([(a,b)],work.get(k,[])):
                    payload=raw[offset+x-a:offset+y-a]
                    chunks+=1;require(chunks<=MAX_SPANS,"RESOURCE_LIMIT","RDS chunk budget")
                    delivery.append(dict(origin=span["origin"],start=x,end=y,encoding="base64",
                                         data=base64.b64encode(payload).decode("ascii")))
                    sent+=y-x
                    delta[k]=merge(delta.get(k,[])+[(x,y)])
                work[k]=merge(work.get(k,[])+[(a,b)])
                offset+=b-a
            skipped+=len(raw)-sum(x["end"]-x["start"] for x in delivery)
            d["delivery"]=delivery
            d["delivered_bytes"]=sum(x["end"]-x["start"] for x in delivery)
    require(sum(len(x) for x in work.values())<=MAX_SPANS,"RESOURCE_LIMIT","RDS history capacity")
    out["rds"]=dict(contract="rds-delivery/1",delivered_bytes=sent,suppressed_bytes=skipped,
                    domain="TEXT_EXACT_VIP",source_geometry="FULL_VERIFIED_SOURCE")
    require(len(canonical(out))<=MAX_FRAME-65536,"RESOURCE_LIMIT","RDS response budget")
    return out,delta
def TrLog():return dict(task="RDS_T002",status="SUCCESS",vu="CHECKED")
def execute(result,history):
    VU(result,history);return AE(result,history)
