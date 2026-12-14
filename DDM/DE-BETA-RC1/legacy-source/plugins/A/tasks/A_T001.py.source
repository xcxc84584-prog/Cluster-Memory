"""A: normalize caller-supplied metadata only; no file IO or authorization."""
from common import Fault, require
from linker.abc_wire import CONTRACT, exact, location, text_id, u64, revision

OPS = ("CREATE","INSERT","READ","UPDATE","DELETE","EXECUTE")
MUTATIONS = ("CREATE","INSERT","UPDATE","DELETE")
def coordinate(p):
    exact(p, ("S","F","L","W","V"))
    return dict(S=text_id(p["S"]), F=text_id(p["F"]), L=u64(p["L"],1),
                W=u64(p["W"],1), V=revision(p["V"]))

def target(t):
    require(type(t) is dict,"INVALID_REQUEST","Invalid target")
    k=t.get("kind")
    if k=="coordinate":
        exact(t,("kind","point"),("position",))
        result=dict(kind=k,point=coordinate(t["point"]))
        if "position" in t:
            require(t["position"] in ("before","after"),"INVALID_REQUEST","Invalid position")
            result["position"]=t["position"]
        return result
    if k=="coordinate_range":
        exact(t,("kind","start","end"))
        a,b=coordinate(t["start"]),coordinate(t["end"])
        require(all(a[x]==b[x] for x in ("S","F","V")),"INVALID_REQUEST","Mixed coordinate identity")
        require((int(a["L"]),int(a["W"])) <= (int(b["L"]),int(b["W"])),"INVALID_REQUEST","Reversed range")
        return dict(kind=k,start=a,end=b)
    if k=="filename":
        exact(t,("kind","storage","name","scope"))
        require(t["scope"] in ("whole","start"),"INVALID_REQUEST","Invalid filename scope")
        name=text_id(t["name"])
        require(not any(c in name for c in ("\\",":","\x00")) and
                all(x not in ("",".","..") for x in name.split("/")),
                "INVALID_REQUEST","Invalid relative filename")
        return dict(kind=k,storage=text_id(t["storage"]),name=name,scope=t["scope"])
    raise Fault("UNSUPPORTED_TARGET","Target kind not supported in stage 01")

def CP(p):
    exact(p,("contract_version","operation_id","operation","target"),
          ("location_code","expected_current_revision","expected_iteration",
           "coordinate_version","binding_token","data_ref","output"))
    require(p["contract_version"]==CONTRACT,"VERSION_MISMATCH","Expected abc-command/2")
    require(p["operation"] in OPS,"UNSUPPORTED_OPERATION","Unknown operation")

def VU(p):
    # Structural checks only. Not a resource permit or proof of identity.
    CP(p)
    return "STRUCTURE_ONLY"

def metadata_command(p):
    """Typed control-plane target; never masquerades as a file or coordinate."""
    exact(p,("contract_version","operation_id","operation","target"),("data_ref",))
    op=p["operation"];t=p["target"]
    require(op in ("CREATE","READ","UPDATE","DELETE"),"UNSUPPORTED_OPERATION","Metadata declaration CRUD only")
    base=("kind","plugin","scope")
    if t.get("kind")=="metadata_instance_query":
        exact(t,base+("query_digest",))
        require(op=="READ" and t["plugin"] in ("D","E") and "data_ref" not in p,"INVALID_REQUEST","Metadata query target")
        return dict(contract_version=CONTRACT,operation_id=text_id(p["operation_id"]),operation=op,
                    target=dict(kind=t["kind"],plugin=t["plugin"],scope=text_id(t["scope"]),query_digest=revision(t["query_digest"])))
    instance=t.get("kind")=="metadata_instance"
    fields=({"CREATE":("id",),"READ":("id",),"UPDATE":("id","expected_generation"),"DELETE":("id","expected_generation")} if instance else {"CREATE":("id",),"READ":("limit",),"UPDATE":("id","expected_revision"),"DELETE":("id","expected_revision","state")})
    exact(t,base+fields[op],("after",) if op=="READ" and not instance else ())
    require(t["kind"] in ("metadata_declaration","metadata_instance") and t["plugin"] in ("D","E"),"INVALID_REQUEST","Metadata target")
    target=dict(kind=t["kind"],plugin=t["plugin"],scope=text_id(t["scope"]))
    if op!="READ" or instance:target["id"]=text_id(t["id"])
    if op in ("UPDATE","DELETE"):
        k="expected_generation" if instance else "expected_revision"
        target[k]=u64(t[k],1)
        require(int(target[k])<2**53,"INVALID_REQUEST","Metadata CAS")
    if op=="DELETE" and not instance:
        require(t["state"] in ("RETIRED","REVOKED"),"INVALID_REQUEST","Metadata transition")
        target["state"]=t["state"]
    if op=="READ" and not instance:
        require(type(t["limit"]) is int and 1<=t["limit"]<=8,"RESOURCE_LIMIT","Metadata page")
        target["limit"]=t["limit"]
        if t.get("after") is not None:
            a=t["after"];exact(a,("id","revision"))
            rev=u64(a["revision"],1);require(int(rev)<2**53,"INVALID_REQUEST","Metadata cursor")
            target["after"]=dict(id=text_id(a["id"]),revision=rev)
    out=dict(contract_version=CONTRACT,operation_id=text_id(p["operation_id"]),operation=op,target=target)
    if op in ("CREATE","UPDATE"):
        require("data_ref" in p,"INVALID_REQUEST","Metadata payload reference required")
        x=p["data_ref"];exact(x,("id","bytes","sha256","encoding"))
        n=u64(x["bytes"],1)
        require(x["encoding"]=="utf8" and int(n)<=65536,"RESOURCE_LIMIT","Metadata payload bound")
        out["data_ref"]=dict(id=text_id(x["id"]),bytes=n,sha256=revision(x["sha256"]),encoding="utf8")
    else:require("data_ref" not in p,"INVALID_REQUEST","Unexpected metadata payload")
    return out

def AE(p):
    if type(p["target"]) is dict and p["target"].get("kind") in ("metadata_declaration","metadata_instance","metadata_instance_query"):
        return metadata_command(p)
    op=p["operation"]
    require(op not in MUTATIONS or "location_code" in p,"INVALID_LOCATION_CODE","Mutation requires explicit location code")
    code=p.get("location_code","10")
    location(code)
    t=target(p["target"])
    require("position" not in t or op=="INSERT","INVALID_REQUEST","Position only for INSERT")
    require(op!="CREATE" or t["kind"]=="filename","INVALID_REQUEST","CREATE requires filename")
    out=dict(contract_version=CONTRACT,operation_id=text_id(p["operation_id"]),
             operation=op,target=t,location_code=code)
    for k in ("coordinate_version","binding_token"):
        if k in p: out[k]=text_id(p[k])
    if "expected_current_revision" in p: out["expected_current_revision"]=revision(p["expected_current_revision"])
    if "expected_iteration" in p: out["expected_iteration"]=u64(p["expected_iteration"])
    if "data_ref" in p:
        require(op in ("CREATE","INSERT","UPDATE"),"INVALID_REQUEST","Unexpected data reference")
        x=p["data_ref"]
        exact(x,("id","bytes","sha256","encoding"))
        require(x["encoding"] in ("utf8","utf16le","utf16be","binary"),"INVALID_REQUEST","Unknown encoding")
        out["data_ref"]=dict(id=text_id(x["id"]),bytes=u64(x["bytes"]),sha256=revision(x["sha256"]),encoding=x["encoding"])
        require(int(out["data_ref"]["bytes"])<=1<<40,"RESOURCE_LIMIT","Payload exceeds 1 TiB")
    elif op in ("INSERT","UPDATE"):
        raise Fault("INVALID_REQUEST","Data reference required")
    if "output" in p:
        exact(p["output"],("kind",))
        require(p["output"]["kind"] in ("metadata","stream"),"INVALID_REQUEST","Unknown output")
        out["output"]=dict(p["output"])
    return out

def TrLog(status):
    # Stage 01 local diagnostic, not a durable MainCore audit record.
    return dict(task="A_T001",status=status,executed=False,audit="NOT_CONNECTED")

def execute(p):
    VU(p)
    return dict(command=AE(p),executed=False,authorization="NOT_EVALUATED",diagnostic=TrLog("NORMALIZED"))
