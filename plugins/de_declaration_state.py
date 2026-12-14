"""Pure shared declaration lifecycle algorithm; D/E retain independent state."""
from common import require
from linker.abc_wire import exact
from linker.de_metadata_wire import validate,PAGE_MAX,MAX_RECEIPTS,MAX_DECLARATIONS
from linker.managed_wire import digest
class State:
    def __init__(self,doc):
        self.doc=doc;self.heads={};self.names={};self.rows={};self.receipts={};self.instances={};self.tombstones=set()
        for ev in doc["events"]:
            exact(ev,("action","body"))
            require(ev["action"]!="list","INVALID_REQUEST","Read in declaration history")
            self.apply(ev["action"],ev["body"],replay=True)
    def apply(self,action,b,replay=False):
        if type(action) is str and action.startswith("instance."):
            from plugins.de_instance_state import apply
            return apply(self,action,b,replay)
        validate(dict(plugin=self.doc["plugin"],scope=self.doc["scope"],action=action,body=b))
        if action=="list":
            cursor=b.get("after");after=(cursor["id"],int(cursor["revision"])) if cursor else ("",0)
            limit=b.get("limit",PAGE_MAX)
            rows=[self.rows[k].copy() for k in sorted(self.rows) if k>after][:limit+1]
            return dict(items=rows[:limit],next=dict(id=rows[limit-1]["id"],revision=rows[limit-1]["revision"]) if len(rows)>limit else None),False
        oid=b["operation_id"];sig=digest([action,b])
        if oid in self.receipts:
            old,result=self.receipts[oid]
            require(not replay and old==sig,"OPERATION_CONFLICT","Declaration operation reused")
            return result.copy(),False
        require(len(self.receipts)<MAX_RECEIPTS,"RESOURCE_LIMIT","Declaration receipt budget")
        if action=="create":
            did=b["id"];name=b["name"]
            require(did not in self.heads and name not in self.names,"DECLARATION_CONFLICT","Declaration exists")
            require(len(self.rows)<MAX_DECLARATIONS,"RESOURCE_LIMIT","Declaration revision budget")
            rev=1;self.names[name]=did
            self.rows[did,rev]=dict(id=did,revision=rev,name=name,description=b["description"],state="ACTIVE")
            self.heads[did]=rev;result=dict(id=did,revision=rev)
        elif action=="revise":
            did=b["id"];old=int(b["expected"])
            require(self.heads.get(did)==old,"REVISION_CONFLICT","Head revision changed")
            require(self.rows[did,old]["state"]=="ACTIVE","DECLARATION_INACTIVE","Head inactive")
            require(len(self.rows)<MAX_DECLARATIONS and old+1<2**53,"RESOURCE_LIMIT","Declaration revision budget")
            self.rows[did,old]["state"]="RETIRED";rev=old+1
            self.rows[did,rev]=dict(self.rows[did,old],revision=rev,description=b["description"],state="ACTIVE")
            self.heads[did]=rev;result=dict(id=did,revision=rev)
        else:
            did=b["ref"]["id"];rev=int(b["ref"]["revision"]);state=b["state"]
            row=self.rows.get((did,rev))
            require(row is not None and (row["state"]=="ACTIVE" or (row["state"]=="RETIRED" and state=="REVOKED")),"DECLARATION_INACTIVE","Invalid transition")
            row["state"]=state;result=dict(id=did,revision=rev,state=state)
        self.receipts[oid]=(sig,result)
        if not replay:self.doc["events"].append(dict(action=action,body=b))
        return result.copy(),True
