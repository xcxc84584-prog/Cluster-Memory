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
        require(set(p)<={"kind","snapshot_id","id","version"},"INVALID_ARGUMENT","Unknown detail field")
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
        return {"schema":"gateway-capabilities/1","runtime_ready":False,"capabilities":{x["capability"]:{"available":x["available"],"code":"OK" if x["available"] else "NOT_SUPPORTED"} for x in routes.values()}}
    if "target" not in r:
        return scope.read(r["capability"],trace,server)
    return reader(r["target"],r["operation"],p)
