"""Bounded retrieval EC: private authorized source bytes, joint final fence by caller.
Historical matching is in the stored anchor coordinate domain. No repair writes,
new grants, partial-page success or direct reads of source payload.
"""
import base64,binascii,hashlib
from common import require,Fault
from linker.de_abc_read import read_command
from linker.de_wire import element
from linker.de_metadata import classify_survivors
from linker.abc_wire import MAX_FRAME
from linker.managed_wire import digest
from security_wire import canonical

LIMIT=1<<20
MAX_READS=33

def retrieve(c,r,store,selected,child,source_guard,proofs,*,maintenance=False):
    p=r["payload"];plugin=p["plugin"];cache={};budget=0;reads=0;delivered=0;span_count=0
    def resolve(anchor,*,key=False,deliver=True):
        nonlocal budget,reads,delivered,span_count
        e=element(anchor);a,b=e["start"],e["end"];ss,ff=a["S"],a["F"]
        cache_key=digest(e)
        if cache_key not in cache:
            n=int(b["W"])-int(a["W"])
            require(reads<MAX_READS and 0<n<=LIMIT-budget,"RESOURCE_LIMIT","Retrieval source budget")
            budget+=n;reads+=1
            with c:
                c.execute("BEGIN IMMEDIATE");source_guard(c,ss,ff)
            tm=store.inspect(ss,ff)
            require(tm is not None,"MAPPING_QUARANTINED","Source mapping unavailable")
            stamp=(tm["V"],tm["I"],tm["P"])
            require((ss,ff) not in proofs or proofs[ss,ff]==stamp,"VERSION_CONFLICT","Source changed")
            def stamp_guard(db):
                require(db.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(ss,ff)).fetchone()==stamp,
                        "VERSION_CONFLICT","Source identity changed")
            cmd=read_command(e,tm,"de-query-"+r["request_id"]+"-"+str(reads),
                             coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
            try:reply=child(cmd,authority_guard=source_guard,fg_guard=stamp_guard,origin_evidence=not maintenance)
            except Fault as exc:
                if exc.code in ("RANGE_DELETED","MAPPING_UNAVAILABLE","OUT_OF_BOUNDS"):
                    raise Fault("MAPPING_QUARANTINED","Source mapping unavailable") from None
                raise
            require(reply.get("status")=="READ" and reply.get("encoding")=="base64" and reply.get("V")==tm["V"],
                    "PROTOCOL_ERROR","Retrieval source identity")
            result=classify_survivors(plugin,e,tm,reply.get("ranges"))
            encoded=reply.get("data")
            require(type(encoded) is str and len(encoded)<=((result["bytes"]+2)//3)*4,
                    "PROTOCOL_ERROR","Retrieval source encoding")
            try:raw=base64.b64decode(encoded,validate=True)
            except (ValueError,binascii.Error):raise Fault("PROTOCOL_ERROR","Retrieval source encoding") from None
            require(len(raw)==result["bytes"],"INTEGRITY_ERROR","Retrieval byte count")
            proofs[ss,ff]=stamp
            origins=reply.get("origin_spans")
            if not maintenance:
                from linker.rds_origin_evidence import validate
                origins=validate(origins,len(raw))
            cache[cache_key]=(tm,reply["ranges"],raw,origins)
        tm,ranges,raw,origins=cache[cache_key]
        result=classify_survivors(plugin,e,tm,ranges,key=key)
        if deliver:
            require(len(raw)<=LIMIT-delivered,"RESOURCE_LIMIT","Retrieval delivery byte budget")
            delivered+=len(raw)
            result["data"]=base64.b64encode(raw).decode("ascii")
            result["encoding"]="base64"
            require(len(origins)<=4096-span_count,"RESOURCE_LIMIT","Delivery origin span budget")
            span_count+=len(origins)
            result["origin_evidence"]=dict(contract="rds-origin/1",S=ss,F=ff,V=tm["V"],I=tm["I"],P=tm["P"],binding="binary/fixture",spans=origins,sha256=hashlib.sha256(raw).hexdigest())
        return result
    # Prove the supplied Grammar key itself even when selection is empty.
    if plugin=="E" and not maintenance:resolve(p["body"]["key"],key=True,deliver=False)
    out=[]
    for item in selected["items"]:
        body=item["body"]
        row=dict(id=item["id"],generation=item["generation"])
        if plugin=="D":row["declaration"]=body["declaration"]
        else:
            row["key"]=resolve(body["key"],key=True,deliver=False)
            row["describe"]=body["describe"]
        row["data"]=[dict(id=d["id"],**resolve(d["element"],deliver=not maintenance)) for d in body["data"]]
        out.append(row)
    result=dict(items=out,next=selected["next"],match_domain="ANCHOR_VERSION",
                validation="READ_TIME",persisted_repair=False)
    # Repeated references may duplicate bytes in the response even with
    # cached source proof. Bound serialized output independently.
    require(len(canonical(result))<=MAX_FRAME-65536,"RESOURCE_LIMIT","Retrieval response budget")
    return result
