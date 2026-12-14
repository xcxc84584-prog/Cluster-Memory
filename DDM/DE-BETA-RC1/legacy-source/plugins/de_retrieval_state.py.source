"""Pure selection on private managed history, never an authorization result."""
from common import require
from linker.de_instance_wire import validate,refs
from linker.de_wire import declaration_ref,element,match
from linker.managed_wire import digest
from plugins.de_declaration_state import State

def select(p,doc,version):
    validate(p)
    state=State(doc);b=p["body"];plugin=p["plugin"]
    mode=b.get("mode","EXACT");limit=b.get("limit",2)
    key=declaration_ref(b["key"]) if plugin=="D" else element(b["key"])
    q=digest([plugin,p["scope"],key,mode,limit,b.get("rds_session")])
    cursor=b.get("cursor")
    if cursor is not None:
        require(cursor["V"]==version and cursor["query"]==q,"VERSION_CONFLICT","Retrieval cursor changed")
    after=cursor["after"] if cursor else ""
    if plugin=="D":
        row=state.rows.get((key["id"],int(key["revision"])))
        require(row is not None and row["state"]!="REVOKED","DECLARATION_INACTIVE","Tag unavailable")
    items=[]
    for iid in sorted(state.instances):
        if iid<=after:continue
        item=state.instances[iid];body=item["body"]
        if not all(state.rows.get((ref["id"],int(ref["revision"])),{}).get("state") in ("ACTIVE","RETIRED") for ref in refs(plugin,body)):
            continue
        matches=body["declaration"]==key if plugin=="D" else match(body["key"],key,mode)
        if matches:
            items.append(dict(id=iid,generation=item["generation"],body=body))
            if len(items)==limit:break
    # Never return an unverified next candidate ID. A full page may be followed
    # by an empty page; cursor is bound to the selected metadata snapshot.
    return dict(items=items,next=dict(after=items[-1]["id"],V=version,query=q) if len(items)==limit else None)
