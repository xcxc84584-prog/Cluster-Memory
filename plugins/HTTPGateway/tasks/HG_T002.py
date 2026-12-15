"""Fixed route CP and Linker AE. No generic target/operation passthrough."""
from urllib.parse import parse_qs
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
        require(set(p)<={"through","cursor","limit","keyword","level","method","status","agent","component","operation","start","end","day","order","ids","stats","head"},"INVALID_ARGUMENT","Unknown browse field")
        if "limit" in p:
            require(p["limit"].isascii() and p["limit"].isdigit() and len(p["limit"])<=3,"INVALID_ARGUMENT","Invalid page size")
            p["limit"]=int(p["limit"])
    elif route in ("GET /api/v1/tags","GET /api/v1/grammars"):
        require(set(p)<={"schema","keyword","agent_id","time_type","start","end","sort","limit","cursor","snapshot_id"},"INVALID_ARGUMENT","Unknown list query field")
    elif route=="GET /api/v1/lists/detail":
        require(set(p)<={"kind","snapshot_id","id","version","source_cursor"},"INVALID_ARGUMENT","Unknown detail field")
    elif route=="GET /api/v1/lists/source":
        require(set(p)<={"kind","snapshot_id","id","version","source_id","source_version"},"INVALID_ARGUMENT","Unknown source field")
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
            if cap in ("agents.status","spaces.list","dfcs.stats") and not scope.agent:enabled=False
            caps[cap]={"available":enabled,"code":"OK" if enabled else "NOT_SUPPORTED"}
        return {"schema":"gateway-capabilities/1","runtime_ready":server.ready,"capabilities":caps}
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
    if "target" not in r:
        return scope.read(r["capability"],trace,server)
    return reader(r["target"],r["operation"],p)
