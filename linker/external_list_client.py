"""External List CLI composition. No index database alias or new authority.
Each D/E, C/F, and G call is independently signed. External List candidates
are never managed index coordinates or implicit grants.
"""
import base64,hashlib,os,secrets
from common import call,require
from security_wire import canonical
from linker.de_file_wire import query,encode
from linker.de_live_wire import hash_value
from linker.c_locator_wire import point
from linker.abc_wire import text_id
from linker.de_wire import element

LIMIT=65536

def execute(plugin,action,p,session,reader=call,trace=None):
    require(plugin in ("D","E") and action in ("query","retrieve","reindex","plan"),
            "INVALID_REQUEST","Unknown external List client")
    trace=trace or secrets.token_hex(16)
    scope={k:p[k] for k in ("storage_id","resource","format_ref")}
    for k in ("expected_sha256","expected_binding"):
        if p.get(k) is not None:scope[k]=hash_value(p[k])
    first=reader(plugin,"list.inspect",scope,trace,session=session)
    doc=first["document"];source=first["source"];binding=first["binding"]
    require(first["source_authorization"]=="READ_VERIFIED" and first["actionable"] is False,
            "PROTOCOL_ERROR","External List inspection proof missing")
    if action=="query":
        matches=query(doc,p["key"],p["mode"])
        limit=p["limit"];after=p["after"]
        require(type(limit) is int and 1<=limit<=32 and type(after) is str and len(after)<=256,
                "INVALID_REQUEST","Bounded candidate page required")
        require(not after or ("expected_sha256" in scope and "expected_binding" in scope),
                "INVALID_REQUEST","Continuation requires pinned List SHA and binding")
        rows=sorted((x for x in matches if x["id"]>after),key=lambda x:x["id"])
        result=dict(items=rows[:limit],next_after=rows[limit-1]["id"] if len(rows)>limit else None,
                    source=source,binding=binding,target_identity="NOT_VERIFIED",
                    declaration_authorization="NOT_EVALUATED",actionable=False,trace_id=trace)
        require(len(canonical(result))<=750000,"RESOURCE_LIMIT","Candidate page exceeds response budget")
        return result
    require(os.name=="nt","UNSUPPORTED_PLATFORM","External coordinate retrieval and reindex require Windows C/F")
    require("expected_sha256" in scope and "expected_binding" in scope,
            "INVALID_REQUEST","Explicit List digest and binding required")
    text_id(p["instance_id"]);text_id(p["data_id"])
    rows=[x for x in doc["items"] if x["id"]==p["instance_id"]]
    require(len(rows)==1,"INSTANCE_NOT_FOUND","External List instance unavailable")
    item=rows[0]["body"]
    selected=[x for x in item["data"] if x["id"]==p["data_id"]]
    require(len(selected)==1,"INSTANCE_NOT_FOUND","External List data ID unavailable")
    previous=element(selected[0]["element"])
    require(previous["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Explicit nonempty coordinate range required")
    a,z=previous["start"],previous["end"]
    a=dict(a,L=int(a["L"]),W=int(a["W"]));z=dict(z,L=int(z["L"]),W=int(z["W"]))
    point(a);point(z)
    target=dict(storage_id=p["target_id"],resource=p["target_resource"])
    require(a["S"]==target["storage_id"],"INVALID_REQUEST","List coordinate storage identity differs")
    v=hash_value(p["target_revision"]);sha=hash_value(p["target_sha256"])
    cv=p["coordinate_version"];token=hash_value(p["target_binding"])
    fmt=p["target_format"]
    cscope=dict(target,format_ref=fmt,coordinate_version=cv,binding_token=token,expected_revision=v)
    def current():
        now=reader("G","native.revision",target,trace,session=session)
        require(now["revision"]==v and now["sha256"]==sha,"REVISION_CHANGED","Target version or content changed")
        return now
    def recheck_list():
        check=reader(plugin,"list.inspect",dict(scope,expected_sha256=source["sha256"],
                       expected_binding=binding["binding_token"]),trace,session=session)
        require(check["source"]==source and check["binding"]==binding,"REVISION_CHANGED","List changed before publication")
    def locate(op,**fields):
        q=reader("C","locate."+op,dict(cscope,**fields),trace,session=session)
        require(q["location_verified"] is True and q["mutation_authorized"] is False and
                q["revision"]==v and q["binding_token"]==token and
                q["coordinate"]["S"]==a["S"] and q["coordinate"]["F"]==a["F"],
                "REVISION_CHANGED","Target resource or binding changed")
        return q
    def read_range(off,end):
        require(0<=off<end<2**63 and end-off<=LIMIT,"OUT_OF_BOUNDS","Bounded nonempty range required")
        out=reader("G","native.range",dict(target,expected_revision=v,expected_sha256=sha,
                   offset=off,length=end-off),trace,session=session)
        raw=base64.b64decode(out["data"],validate=True)
        require(out["source_authorization"]=="READ_VERIFIED" and out["mutation_authorized"] is False and
                out["revision"]==v and out["source_sha256"]==sha and out["offset"]==off and
                out["length"]==len(raw)==end-off and hashlib.sha256(raw).hexdigest()==out["sha256"],
                "INTEGRITY_ERROR","Target range proof differs")
        return out
    current()
    if action=="retrieve":
        require(a["V"]==v and z["V"]==v,"REVISION_CHANGED","External List target is stale; reindex explicit range")
        x=locate("reverse",coordinate=a);y=locate("reverse",coordinate=z)
        require(x["coordinate"]==a and y["coordinate"]==z,"PROTOCOL_ERROR","Coordinate reply mismatch")
        result=read_range(x["address"],y["address"])
        recheck_list();current()
        return dict(result,source=source,instance_id=p["instance_id"],data_id=p["data_id"],
                    target_identity="VERIFIED",declaration_authorization="NOT_EVALUATED",
                    trace_id=trace)
    # Explicit reindex, not guessed offset shifting: Agent chooses new range.
    off,end=p["start_offset"],p["end_offset"]
    require(type(off) is int and type(end) is int and 0<=off<end<2**63 and end-off<=LIMIT,
            "OUT_OF_BOUNDS","Explicit new half-open byte range required")
    x=locate("calculate",address=off);y=locate("calculate",address=end)
    require(x["address"]==off and y["address"]==end,"PROTOCOL_ERROR","Coordinate reply mismatch")
    proof=read_range(off,end)
    if action=="plan":
        recheck_list();current()
        return proof
    require(proof["sha256"]==hash_value(p["expected_range_sha256"]),
            "VERSION_CONFLICT","Selected new range differs from Agent's expected content")
    fresh=element(dict(kind="coordinate_range",start=x["coordinate"],end=y["coordinate"]))
    selected[0]["element"]=fresh
    # Only the selected data item is replaced; a Grammar key identical to
    # that exact old element is replaced in the same CAS. No other guesses.
    key_updated=plugin=="E" and item["key"]==previous
    if key_updated:item["key"]=fresh
    raw=encode(doc,doc["kind"])
    list_scope={k:scope[k] for k in ("storage_id","resource")}
    list_now=reader("G","native.revision",list_scope,trace,session=session)
    require(list_now["sha256"]==source["sha256"] and list_now["size"]==source["size"],
            "REVISION_CHANGED","List content changed before CAS")
    # Conservatively reject equal content (including aliases); no edit of
    # the target itself masquerading as a separate List source.
    require(list_now["sha256"]!=sha,"INVALID_RESOURCE","List and target must be distinct sources")
    recheck_list();current()
    import io
    from linker.write_stream import stage
    with stage(io.BytesIO(raw)) as descriptor:
        commit=reader("G","native.patch",dict(list_scope,expected_revision=list_now["revision"],
                expected_sha256=source["sha256"],offset=0,length=source["size"],
                data=descriptor),trace,session=session)
    return dict(commit=commit,instance_id=p["instance_id"],data_id=p["data_id"],
                old_element=previous,new_element=fresh,grammar_key_updated=key_updated,
                target_revision=v,target_range_sha256=proof["sha256"],trace_id=trace,
                index_status="REVALIDATION_REQUIRED",reusable_mutation_authority=False)
