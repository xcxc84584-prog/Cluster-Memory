"""Pure instance lifecycle algorithm on the private managed event document."""
from common import require
from linker.de_instance_wire import validate,refs,MAX_INSTANCES
from linker.de_wire import tag_instance,grammar_instance
from linker.managed_wire import digest
from linker.de_metadata_wire import MAX_RECEIPTS

def apply(state,action,b,replay=False):
    plugin=state.doc["plugin"]
    validate(dict(plugin=plugin,scope=state.doc["scope"],action=action,body=b))
    require(action in ("instance.get","instance.create","instance.update","instance.delete"),"INVALID_REQUEST","Non-persistent instance intent")
    iid=b["id"];old=state.instances.get(iid)
    def visible(body,active=False):
        for ref in refs(plugin,body):
            row=state.rows.get((ref["id"],int(ref["revision"])))
            require(row is not None and (row["state"]=="ACTIVE" if active else row["state"]!="REVOKED"),
                    "DECLARATION_INACTIVE","Declaration reference unavailable")
    if action=="instance.get":
        require(not replay,"INVALID_REQUEST","Read in event history")
        require(old is not None,"INSTANCE_NOT_FOUND","Instance unavailable")
        visible(old["body"])
        return dict(id=iid,generation=old["generation"],body=old["body"]),False
    oid=b["operation_id"];sig=digest([action,b])
    if oid in state.receipts:
        prior,result=state.receipts[oid]
        require(not replay and prior==sig,"OPERATION_CONFLICT","Operation ID reused")
        return result.copy(),False
    require(len(state.receipts)<MAX_RECEIPTS,"RESOURCE_LIMIT","Event receipt budget")
    if action=="instance.create":
        require(old is None and iid not in state.tombstones,"INSTANCE_CONFLICT","Instance exists or retired")
        require(len(state.instances)+len(state.tombstones)<MAX_INSTANCES,"RESOURCE_LIMIT","Instance identity budget")
        gen=1
    else:
        require(old is not None and old["generation"]==int(b["expected"]),"GENERATION_CONFLICT","Instance generation changed")
        gen=old["generation"]+1
        require(gen<2**53,"RESOURCE_LIMIT","Generation exhausted")
    if action=="instance.delete":
        del state.instances[iid];state.tombstones.add(iid)
        result=dict(id=iid,generation=gen,deleted=True)
    else:
        body=(tag_instance if plugin=="D" else grammar_instance)(b["instance"])
        visible(body,active=True)
        state.instances[iid]=dict(generation=gen,body=body)
        result=dict(id=iid,generation=gen)
    state.receipts[oid]=(sig,result)
    if not replay:state.doc["events"].append(dict(action=action,body=b))
    return result.copy(),True
