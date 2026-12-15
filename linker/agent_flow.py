"""Compose signed retrieval with independent, pinned ABC admission."""
import secrets,base64,hashlib
from common import call,require
from linker.abc_wire import exact,text_id

def execute(p,session):
    trace=secrets.token_hex(16)
    exact(p,("operation","operation_id"),("index","query","entry","item","pin","text","storage","name"))
    op=p["operation"]
    require(op in ("CREATE","READ","UPDATE","DELETE"),"INVALID_REQUEST","Unsupported agent operation")
    cmd=dict(contract_version="abc-command/2",operation_id=text_id(p["operation_id"]),operation=op,location_code="00")
    if op=="CREATE":
        exact(p,("operation","operation_id","storage","name","text"))
        cmd.update(target=dict(kind="filename",storage=p["storage"],name=p["name"],scope="whole"),
                   coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
    else:
        fields=["operation","operation_id","index","query","entry","item"]
        if op!="READ":fields.append("pin")
        if op=="UPDATE":fields.append("text")
        exact(p,fields)
        require(p["index"] in ("D","E") and type(p["query"]) is dict and "view" not in p["query"],
                "INVALID_REQUEST","Select D or E query")
        page=call(p["index"],"index.retrieve",p["query"],trace,session)
        hits=[(row,v) for row in page["items"] if row["id"]==p["entry"] for v in row["data"] if v["id"]==p["item"]]
        require(len(hits)==1,"MAPPING_UNAVAILABLE","Select exactly one item on this page")
        row,v=hits[0]
        pin=dict(generation=row["generation"],**{k:v[k] for k in ("element","V","I","P","sha256")})
        if op=="READ":return dict(trace_id=trace,pin=pin,data=v["data"],encoding="base64",mutation_authorized=False)
        require(p["pin"]==pin,"VERSION_CONFLICT","Selection changed; retrieve and review again")
        cmd.update(target=v["element"],coordinate_version="byte-gap/1",binding_token="managed-byte@1.0.0",
                   expected_current_revision=v["V"],expected_iteration=v["I"])
    body=dict(command=cmd)
    if "text" in p:
        require(type(p["text"]) is str,"INVALID_REQUEST","UTF-8 text required")
        raw=p["text"].encode()
        cmd["data_ref"]=dict(id="payload",encoding="utf8",bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        body["data"]=base64.b64encode(raw).decode("ascii")
    result=call("MainCore","abc.execute",body,trace,session)
    return dict(trace_id=trace,result=result,index_status="REVALIDATION_REQUIRED")
