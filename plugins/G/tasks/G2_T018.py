"""Exact bounded external byte range read: R only, never mutation authority."""
import base64,hashlib
from common import require
from linker.de_live_wire import hash_value
from linker.external_policy_wire import check
from ..runtime import run,vu,trlog,load_space
from ..adapters import resource
from ..external_mutation import sample,owned,revision,LIMIT

def CP(p):
    require(type(p) is dict and set(p)=={"storage_id","resource","expected_revision","expected_sha256","offset","length"},
            "INVALID_REQUEST","Exact pinned range selector required")
    require(type(p["storage_id"]) is str and type(p["resource"]) is str and len(p["resource"])<=1024,
            "INVALID_REQUEST","Explicit mounted resource required")
    hash_value(p["expected_revision"]);hash_value(p["expected_sha256"])
    a,n=p["offset"],p["length"]
    require(type(a) is int and type(n) is int and 0<=a<2**63 and 0<n<=LIMIT,
            "OUT_OF_BOUNDS","Bounded nonempty byte range required")
    return p

def AE(c,p):
    s=load_space(c,p["storage_id"])
    require(s["adapter"]=="local","ACCESS_DENIED","Local snapshot only")
    path=resource(c,s,p["resource"])
    observed=sample(path,(p["offset"],p["length"]));key,digest,data,_=observed
    provenance=owned(c,path,observed)
    check(c.grant.get("external_rules"),path,8,provenance)
    v=revision(c,p,path,observed)
    require(v==p["expected_revision"] and digest==p["expected_sha256"],
            "REVISION_CHANGED","Pinned target version or digest differs")
    a,n=p["offset"],p["length"]
    require(n<=c.policy["max_read_bytes"] and a+n<=observed[3].st_size and len(data)==n,"OUT_OF_BOUNDS","Range exceeds source or diagnostic read limit")
    raw=data
    # Both proofs refer to these exact sampled bytes; R_allow is not extended.
    vu(c,p,8,True)
    return dict(storage_id=p["storage_id"],resource=p["resource"],revision=v,source_sha256=digest,
                offset=a,length=n,encoding="base64",data=base64.b64encode(raw).decode("ascii"),
                sha256=hashlib.sha256(raw).hexdigest(),source_authorization="READ_VERIFIED",
                mutation_authorized=False,agent_created=provenance)

def execute(c,p):return run(c,"G2_T018",p,AE,CP,vu,trlog,8,True)
