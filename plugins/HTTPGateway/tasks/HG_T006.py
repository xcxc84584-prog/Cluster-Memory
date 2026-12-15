"""Bounded read-only projection of a specifically selected external List.
No registration, target inference, declaration authority, or write endpoint.
"""
import base64,hashlib,os
from common import require,Fault
from security_wire import canonical
from linker.de_live_wire import parent_payload,hash_value
from linker.abc_wire import text_id

PAGE=25
def CP(p):
    fields={"kind","view","storage_id","resource","format_ref"}
    require(type(p) is dict and fields<=set(p),"INVALID_ARGUMENT","Explicit List scope required")
    require(p["kind"] in ("tag","grammar") and p["view"] in ("page","detail","preview","plan"),"INVALID_ARGUMENT","Invalid external List view")
    view=p["view"]
    pins={"expected_sha256","expected_binding"}
    detail={"instance_id","data_cursor"}
    target={"data_id","target_resource"}
    plan={"start_offset","end_offset"}
    if view=="page":
        require(set(p)<=fields|pins|{"keyword","cursor"},"INVALID_ARGUMENT","Unknown page field")
        require(not set(p)&pins or pins<=set(p),"INVALID_ARGUMENT","Both List pins required")
    else:
        needed=fields|pins|{"instance_id"}
        if view=="detail":
            require(needed<=set(p)<=needed|{"data_cursor"},"INVALID_ARGUMENT","Invalid detail selector")
        else:
            needed|=target
            if view=="plan":needed|=plan
            require(set(p)==needed,"INVALID_ARGUMENT","Exact target selector required")
    scope={k:p[k] for k in ("storage_id","resource","format_ref","expected_sha256","expected_binding") if k in p}
    parent_payload(scope)
    for key in ("cursor","data_cursor","start_offset","end_offset"):
        if key in p:require(type(p[key]) is str and p[key].isascii() and p[key].isdigit() and len(p[key])<=6,"INVALID_ARGUMENT","Invalid offset")
    if p.get("cursor","0")!="0":require(pins<=set(p),"INVALID_ARGUMENT","Page continuation requires both pins")
    require(len(p.get("keyword",""))<=256,"INVALID_ARGUMENT","Keyword exceeds limit")
    for k in ("instance_id","data_id"):
        if k in p:text_id(p[k])
    require(len(p.get("target_resource",""))<=1024,"INVALID_RESOURCE","Target resource too long")
    return scope

def AE(p,scope,trace):
    selector=CP(p)
    plugin="D" if p["kind"]=="tag" else "E"
    result=scope.signed(plugin,"list.inspect",selector,trace)
    require(result["source_authorization"]=="READ_VERIFIED" and result["actionable"] is False,
            "PROTOCOL_ERROR","External List inspection proof missing")
    doc=result["document"];source=result["source"];binding=result["binding"]
    out=dict(schema="ui-external-list/1",kind=p["kind"],view=p["view"],source=source,binding=binding,
             declaration_authorization="NOT_EVALUATED",retrieval_count=None,mutation_authorized=False)
    if p["view"]=="page":
        keyword=p.get("keyword","").casefold()
        rows=sorted(doc["items"],key=lambda x:x["id"])
        def matches(x):
            return keyword in x["id"].casefold() or any(keyword in ref["id"].casefold() for ref in
              ([x["body"]["declaration"]] if plugin=="D" else [d["declaration"] for d in x["body"]["describe"]]))
        found=[x for x in rows if matches(x)]
        start=int(p.get("cursor","0"))
        require(start<=len(found),"INVALID_ARGUMENT","Cursor outside result")
        out.update(total=len(rows),matched=len(found),next_cursor=str(start+PAGE) if start+PAGE<len(found) else None,
                   items=[dict(id=x["id"],name=x["body"]["declaration"]["id"] if plugin=="D" else x["id"],
                               source_count=len(x["body"]["data"]),target_status="NOT_VERIFIED")
                          for x in found[start:start+PAGE]])
        return out
    row=next((x for x in doc["items"] if x["id"]==p["instance_id"]),None)
    require(row is not None,"INSTANCE_NOT_FOUND","List instance unavailable")
    items=row["body"]["data"]
    if p["view"]=="detail":
        start=int(p.get("data_cursor","0"));require(start<len(items),"INVALID_ARGUMENT","Data cursor outside result")
        out.update(instance_id=row["id"],definition=row["body"].get("declaration",row["body"].get("key")),
                   items=items[start:start+PAGE],next_cursor=str(start+PAGE) if start+PAGE<len(items) else None)
        require(len(canonical(out))<=750000,"RESOURCE_LIMIT","Detail page exceeds response budget")
        return out
    require(os.name=="nt","UNSUPPORTED_PLATFORM","Target coordinate checks require Windows C/F")
    selected=next((x for x in items if x["id"]==p["data_id"]),None)
    require(selected is not None and selected["element"]["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Select an explicit coordinate range")
    old=selected["element"];target_id=old["start"]["S"]
    target=dict(storage_id=target_id,resource=p["target_resource"])
    v=scope.signed("G","native.revision",target,trace)
    params=dict(selector,instance_id=row["id"],data_id=selected["id"],
                target_id=target_id,target_resource=p["target_resource"],target_format=binding["format_ref"],
                target_binding=binding["binding_token"],coordinate_version=binding["coordinate_version"],
                target_revision=v["revision"],target_sha256=v["sha256"])
    from linker.external_list_client import execute
    # No direct calls to write-capable client actions from HTTP.
    if p["view"]=="preview":
        proof=execute(plugin,"retrieve",params,scope.agent,reader=scope.reader,trace=trace)
    else:
        params.update(start_offset=int(p["start_offset"]),end_offset=int(p["end_offset"]))
        proof=execute(plugin,"plan",params,scope.agent,reader=scope.reader,trace=trace)
    raw=base64.b64decode(proof["data"],validate=True)
    require(len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==proof["sha256"],"INTEGRITY_ERROR","Invalid preview proof")
    try:text=raw.decode("utf8");encoding="utf8"
    except UnicodeError:text=None;encoding="binary"
    out.update(instance_id=row["id"],data_id=selected["id"],target_revision=proof["revision"],
               target_identity="VERIFIED",range_sha256=proof["sha256"],length=len(raw),text=text,encoding=encoding)
    if p["view"]=="plan":
        params["expected_range_sha256"]=proof["sha256"]
        out.update(proposal=dict(command=plugin.lower()+" list reindex",parameters=params),target_identity="VERIFIED_NEW_RANGE")
    return out
