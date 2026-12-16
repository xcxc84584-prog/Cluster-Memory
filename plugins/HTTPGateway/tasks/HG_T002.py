"""Fixed route CP and Linker AE. No generic target/operation passthrough."""
from urllib.parse import parse_qs
from pathlib import Path
import os,re
from common import require, Fault
def CP(route,query,routes):
    require(route in routes,"NOT_FOUND","Route not found")
    require(len(query)<=32768,"INVALID_ARGUMENT","Query too large")
    p=parse_qs(query,keep_blank_values=True,max_num_fields=20)
    require(all(len(v)==1 for v in p.values()),"INVALID_ARGUMENT","Duplicate query parameter")
    p={k:v[0] for k,v in p.items()}
    if route=="GET /api/v1/logs":
        require(set(p)<={"after","through","limit"},"INVALID_ARGUMENT","Unknown log query field")
        if "limit" in p:
            require(p["limit"].isascii() and p["limit"].isdigit() and len(p["limit"])<=3,"INVALID_ARGUMENT","Invalid page size")
            p["limit"]=int(p["limit"])
    elif route=="GET /api/v1/logs/query":
        require(set(p)<={"through","cursor","limit","keyword","level","method","status","agent","component","operation","start","end","day","order","ids","stats","head","facets","select_ids"},"INVALID_ARGUMENT","Unknown browse field")
        if "limit" in p:
            require(p["limit"].isascii() and p["limit"].isdigit() and len(p["limit"])<=3,"INVALID_ARGUMENT","Invalid page size")
            p["limit"]=int(p["limit"])
    elif route in ("GET /api/v1/tags","GET /api/v1/grammars"):
        require(set(p)<={"schema","keyword","agent_id","time_type","start","end","sort","limit","cursor","snapshot_id"},"INVALID_ARGUMENT","Unknown list query field")
    elif route=="GET /api/v1/lists/detail":
        require(set(p)<={"kind","snapshot_id","id","version","source_cursor"},"INVALID_ARGUMENT","Unknown detail field")
    elif route=="GET /api/v1/lists/source":
        require(set(p)<={"kind","snapshot_id","id","version","source_id","source_version"},"INVALID_ARGUMENT","Unknown source field")
    elif route=="GET /api/v1/lists/external":
        from .HG_T006 import CP as external_CP
        external_CP(p)
    elif route=="GET /api/v1/spaces/children":
        require(set(p)=={"storage_id","directory"},"INVALID_ARGUMENT","Exact directory selector required")
    else:
        require(not p,"INVALID_ARGUMENT","No query fields accepted")
    return p
def AE(route,query,routes,reader,scope=None,trace=None,server=None):
    p=CP(route,query,routes)
    r=routes[route]
    if not r["available"]: raise Fault("NOT_SUPPORTED","Authorized core adapter is not implemented")
    if r["capability"]=="capabilities.describe":
        caps={}
        for item in routes.values():
            cap=item["capability"]
            enabled=item["available"]
            if cap in ("tags.list","grammars.list","lists.detail","lists.source.preview"):
                required={"tags.list":{"D"},"grammars.list":{"E"}}.get(cap,{"D","E"})
                enabled=bool(scope.agent and required-server.disabled)
            if cap=="lists.external":enabled=bool(scope.agent)
            if cap in ("agents.status","spaces.list","dfcs.stats") and not scope.agent:enabled=False
            if cap in ("spaces.tree","spaces.children"):
                enabled=enabled and bool(server.mount_admin and scope.agent)
            if cap in ("spaces.mount","spaces.unmount"):
                enabled=enabled and storage_enabled(scope,server)
            caps[cap]={"available":enabled,"code":"OK" if enabled else "NOT_SUPPORTED"}
        return {"schema":"gateway-capabilities/1","runtime_ready":server.ready,"owner_native_review":owner_enabled(scope,server),"capabilities":caps}
    if r["capability"] in ("tags.list","grammars.list","lists.detail","lists.source.preview"):
        if not scope.agent or (r["capability"]=="tags.list" and "D" in server.disabled) or (r["capability"]=="grammars.list" and "E" in server.disabled):raise Fault("NOT_SUPPORTED","No signed private index session")
        kind={"tags.list":"tag","grammars.list":"grammar"}.get(r["capability"]) or p.pop("kind",None)
        require(kind in ("tag","grammar"),"INVALID_ARGUMENT","Invalid list kind")
        plugin="D" if kind=="tag" else "E"
        if r["capability"]=="lists.source.preview":
            import base64
            result=scope.signed(plugin,"index.retrieve",dict(view="preview",**p),trace)
            entry=result["items"][0]
            require(entry["target_authorization"]=="READ_VERIFIED","ACCESS_DENIED","Read verification missing")
            raw=base64.b64decode(entry["data"][0]["data"],validate=True)
            require(len(raw)<=262144,"RESOURCE_LIMIT","Preview exceeds limit")
            return dict(kind=kind,snapshot_id=p["snapshot_id"],id=p["id"],version=int(p["version"]),
                        source_id=p["source_id"],source_version=entry["generation"],status="available",text=raw.decode("utf8"))
        view="detail" if r["capability"]=="lists.detail" else "page"
        return scope.signed(plugin,"index.declarations",dict(view=view,**p),trace)
    if r["capability"]=="lists.external":
        from .HG_T006 import AE as external_AE
        return external_AE(p,scope,trace)
    if r["capability"]=="spaces.children":
        require(server.mount_admin,"NOT_SUPPORTED","Local management opt-in required")
        if owner_enabled(scope,server):
            try:return scope.signed("G","space.owner.children",dict(view="tree",**p),trace)
            except Fault as exc:
                if exc.code!="ACCESS_DENIED":raise
        return scope.signed("G","native.list",dict(view="tree",**p),trace)
    if "target" not in r:
        return scope.read(r["capability"],trace,server)
    return reader(r["target"],r["operation"],p)

def owner_enabled(scope,server):
    return bool(getattr(server,"owner_review",False) and scope.agent and
                str(scope.agent.get("rwxd","")).startswith("1") and not scope.owner_policy)

def storage_enabled(scope,server):
    # Capability is advisory; the signed G route always runs its own VU.
    if getattr(server,"owner_review",False) and not scope.owner_policy:return owner_enabled(scope,server)
    return bool(server.mount_admin and scope.agent and
                str(scope.agent.get("rwxd","")) in ("1110","1111"))

def storage_CP(route,p):
    require(type(p) is dict,"INVALID_ARGUMENT","Storage object required")
    if route=="POST /api/v1/spaces/unmount" and set(p)=={"entries"}:
        require(type(p["entries"]) is list and 1<=len(p["entries"])<=64,"INVALID_ARGUMENT","Invalid batch size")
        return p
    fields={"storage_id","source"} if route=="POST /api/v1/spaces/mount" else {"storage_id"}
    require(fields<=set(p)<=fields|({"kind"} if "source" in fields else set()),"INVALID_ARGUMENT","Unexpected storage fields")
    identifier=p["storage_id"]
    require(type(identifier) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",identifier),
            "INVALID_ID","Invalid storage identifier")
    if "source" not in p:return {"storage_id":identifier}
    source=p["source"]
    require(type(source) is str and 1<=len(source)<=4096 and not any(ord(x)<32 for x in source)
            and "://" not in source and not source.startswith(("//","\\\\")),
            "INVALID_SOURCE","Use an absolute local file or directory")
    path=Path(source)
    require(path.is_absolute() and ".." not in path.parts,
            "INVALID_SOURCE","Use an absolute local path without traversal")
    if os.name=="nt":
        require(re.fullmatch("[A-Za-z]:",path.drive) and
                all(":" not in part and not part.endswith((" ",".")) and
                    not re.fullmatch(r"(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])",part.split(".")[0].rstrip(" "),re.I)
                    for part in path.parts[1:]),
                "INVALID_SOURCE","Use an ordinary drive-local path")
    payload=dict(storage_id=identifier,source=source,format="builtin-local@1.0.0",mode="read-only")
    if "kind" in p:
        require(p["kind"] in ("file","folder"),"INVALID_SOURCE","Invalid source kind")
        payload["expected_kind"]="directory" if p["kind"]=="folder" else "file"
    return payload

def storage_AE(route,p,scope,server,trace):
    require(route in ("POST /api/v1/spaces/mount","POST /api/v1/spaces/unmount"),
            "NOT_SUPPORTED","Storage operation unavailable")
    require(server.mount_admin,"NOT_SUPPORTED","Storage administration requires explicit local opt-in")
    require(storage_enabled(scope,server),"ACCESS_DENIED","Read, write and execute session permissions required")
    payload=storage_CP(route,p)
    op="space.mount" if "source" in payload else "space.unmount"
    actual="space.owner."+op.split(".")[1] if owner_enabled(scope,server) else op
    result=scope.signed("G",actual,payload,trace)
    if "entries" in payload:
        require(result.get("storage_ids")==[x["storage_id"] for x in payload["entries"]] and result.get("source_deleted") is False,
                "PROTOCOL_ERROR","Batch unmount response mismatch")
        return dict(storage_ids=result["storage_ids"],state="unmounted",source_deleted=False)
    require(result.get("storage_id")==payload["storage_id"],"PROTOCOL_ERROR","Storage response mismatch")
    if op=="space.mount":
        require(result.get("state")=="mounted" and result.get("mode")=="read-only",
                "PROTOCOL_ERROR","Invalid mounted state")
        return {k:result[k] for k in ("storage_id","state","mode","format")}
    require(result.get("state")=="unmounted" and result.get("source_deleted") is False,
            "PROTOCOL_ERROR","Invalid unmount response")
    return dict(storage_id=result["storage_id"],state="unmounted",source_deleted=False)

