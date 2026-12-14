"""Managed declaration EC: use existing signed ABC read/update, no direct payload IO.
The caller is MainCore, not a public endpoint. Parent and child grants are
rechecked by the ABC commit fence. No authority lock is held while waiting for FG.
"""
import base64,binascii,hashlib
from common import require,request,Fault
from security_wire import mac
from linker.abc_wire import text_id
from linker.de_managed_declarations import load,encode,LIMIT
from linker.de_metadata import dispatch_managed
from linker.managed_wire import digest
from linker.de_managed_list_fixture import command
from linker.abc_snapshot_pipeline import SnapshotStore
from .abc_beta import execute as abc_execute

def run(c,r,pol,root,authority_db,*,binding,private_scope,session_secret,session_id,guard,normalized):
    p=r["payload"];s,f=text_id(binding[1]),text_id(binding[2])
    home=root/"abc-beta"
    require(home.is_dir() and (home/"managed-unified-fixture.sqlite3").is_file()
            and (home/"authority.key").is_file(),"NOT_INITIALIZED","Owner must provision managed resource")
    key=(home/"authority.key").read_bytes();require(len(key)==32,"INVALID_CONFIG","Authority key")
    # Only private manifest geometry here; actual bytes are read through ABC.
    store=SnapshotStore(home,key);m=store.inspect(s,f)
    require(m is not None and 0<m["size"]<=LIMIT,"MAPPING_UNAVAILABLE","Managed declaration snapshot missing")
    require(m.get("binding_token","binary/fixture")=="binary/fixture","UNSUPPORTED_TARGET","Managed declaration binding")
    def child(cmd,data=None):
        payload=dict(command=cmd)
        if data is not None:payload["data"]=base64.b64encode(data).decode("ascii")
        req=request("MainCore","abc.execute",payload,trace=r["trace_id"])
        req["auth"]=dict(session_id=session_id,tag=mac(session_secret,{"session_id":session_id,"request":req}))
        return abc_execute(c,req,pol,root,authority_db,_de_guard=guard)
    # Full-resource replacement: distinct read and write operation IDs.
    read_id="de-read-"+r["request_id"]
    reply=child(command(m,"READ",read_id))
    require(reply.get("status")=="READ" and reply.get("encoding")=="base64"
            and reply.get("V")==m["V"] and reply.get("ranges")==[[0,m["size"]]],"PROTOCOL_ERROR","Managed declaration read identity")
    try:raw=base64.b64decode(reply["data"],validate=True)
    except (KeyError,ValueError,TypeError,binascii.Error):raise Fault("PROTOCOL_ERROR","Managed declaration encoding") from None
    require(len(raw)==m["size"],"INTEGRITY_ERROR","Managed declaration read length")
    doc=load(raw,p["plugin"],private_scope)
    with c:
        c.execute("BEGIN IMMEDIATE")
        guard(c,s,f)
        result,changed=dispatch_managed(p,doc,normalized,r["request_id"],lambda:guard(c,s,f))
    if changed:
        # Stable resource-scoped operation identity; ABC commit also validates V/I.
        oid="de-write-"+digest([p["plugin"],private_scope,s,f,p["body"]["operation_id"]])
        data=encode(doc);cmd=command(m,"UPDATE",oid)
        cmd["data_ref"]=dict(id="de-declarations",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary")
        out=child(cmd,data)
        require(out.get("status")=="COMMITTED","PROTOCOL_ERROR","Managed declaration commit confirmation")
        n=out["manifest"]
        require((n["S"],n["F"],n["I"],n["size"])==(s,f,m["I"]+1,len(data)) and n["V"]!=m["V"],
                "PROTOCOL_ERROR","Managed declaration commit identity")
    if not changed:
        with c:
            c.execute("BEGIN IMMEDIATE");guard(c,s,f)
    # No raw data or coordinates delivered. Never claim a post-update read grant.
    return dict(result=result,diagnostic=dict(task=p["plugin"]+"_T002",status="SUCCESS",
                vu="CHECKED",storage="ABC_MANAGED",changed=changed))
