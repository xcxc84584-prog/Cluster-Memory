"""Managed declaration EC: use existing signed ABC read/update, no direct payload IO.
The caller is MainCore, not a public endpoint. Parent and child grants are
rechecked by the ABC commit fence. No authority lock is held while waiting for FG.
"""
import base64,binascii,hashlib
from common import require,request,Fault
from security_wire import mac
from linker.abc_wire import text_id
from linker.de_managed_declarations import load,append_event,LIMIT
from linker.de_metadata import dispatch_managed,dispatch_instance,dispatch_retrieval
from linker.de_instance_wire import elements
from linker.de_abc_read import read_command
from .de_managed_binding import reserved
from linker.managed_wire import digest
from linker.abc_managed_resource import command,insert
from linker.abc_snapshot_pipeline import SnapshotStore
from .abc_beta import execute as abc_execute

def run(c,r,pol,root,authority_db,*,binding,private_scope,session_secret,session_id,guard,normalized,source_guard):
    p=r["payload"];instance=r["operation"]=="de.instance";query=instance and p["action"]=="instance.query";s,f=text_id(binding[1]),text_id(binding[2])
    home=root/"abc-beta"
    require(home.is_dir() and (home/"managed-unified-fixture.sqlite3").is_file()
            and (home/"authority.key").is_file(),"NOT_INITIALIZED","Owner must provision managed resource")
    key=(home/"authority.key").read_bytes();require(len(key)==32,"INVALID_CONFIG","Authority key")
    # Only private manifest geometry here; actual bytes are read through ABC.
    store=SnapshotStore(home,key);m=store.inspect(s,f)
    require(m is not None and 0<m["size"]<=LIMIT,"MAPPING_UNAVAILABLE","Managed declaration snapshot missing")
    require(m.get("binding_token","binary/fixture")=="binary/fixture","UNSUPPORTED_TARGET","Managed declaration binding")
    def child(cmd,data=None,*,authority_guard=guard,fg_guard=None):
        payload=dict(command=cmd)
        if data is not None:payload["data"]=base64.b64encode(data).decode("ascii")
        req=request("MainCore","abc.execute",payload,trace=r["trace_id"])
        req["auth"]=dict(session_id=session_id,tag=mac(session_secret,{"session_id":session_id,"request":req}))
        return abc_execute(c,req,pol,root,authority_db,_de_guard=authority_guard,_fg_guard=fg_guard)
    # Read the authorized snapshot; append only the newly validated event.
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
        if query:
            selected=dispatch_retrieval(p,doc,m["V"],normalized,r["request_id"],lambda:guard(c,s,f))
            changed=False
        else:
            task=dispatch_instance if instance else dispatch_managed
            result,changed=task(p,doc,normalized,r["request_id"],lambda:guard(c,s,f))
    # Source reads are signed ABC requests, never direct data access. The
    # owner-approved source registry fixes the byte-gap interpretation.
    proofs={}
    if query:
        from .de_retrieval import retrieve
        result=retrieve(c,r,store,selected,child,source_guard,proofs)
    elif instance and p["action"]!="instance.delete":
        body=result["body"] if p["action"]=="instance.get" else p["body"]["instance"]
        for j,e in enumerate(elements(p["plugin"],body)):
            a=e["start"];ss,ff=a["S"],a["F"]
            with c:
                c.execute("BEGIN IMMEDIATE");source_guard(c,ss,ff)
            tm=store.inspect(ss,ff)
            require(tm is not None and tm["V"]==a["V"],"VERSION_CONFLICT","Instance requires current source revision")
            require(int(e["end"]["W"])-1<=tm["size"],"OUT_OF_BOUNDS","Instance source range")
            stamp=(tm["V"],tm["I"],tm["P"])
            require((ss,ff) not in proofs or proofs[ss,ff]==stamp,"VERSION_CONFLICT","Source changed")
            def stamp_guard(db):
                require(db.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(ss,ff)).fetchone()==stamp,
                        "VERSION_CONFLICT","Source identity changed")
            cmd=read_command(e,tm,"de-source-"+r["request_id"]+"-"+str(j),
                             coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
            proof=child(cmd,authority_guard=source_guard,fg_guard=stamp_guard)
            expected=[[int(a["W"])-1,int(e["end"]["W"])-1]]
            require(proof.get("status")=="READ" and proof.get("V")==tm["V"] and proof.get("ranges")==expected,
                    "VERSION_CONFLICT","Source proof mismatch")
            proofs[ss,ff]=stamp
            del proof
    def check_proofs(db):
        for (ss,ff),stamp in proofs.items():
            require(db.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(ss,ff)).fetchone()==stamp,
                    "VERSION_CONFLICT","Instance source proof expired")
    def commit_guard(conn,ss,ff):
        guard(conn,ss,ff)
        for ts,tf in proofs:source_guard(conn,ts,tf)
    def write_fence(db):
        check_proofs(db)
        # The append introduces exactly one Origin and increments P once.
        require(db.execute("SELECT i,p FROM head WHERE s=? AND f=?",(s,f)).fetchone()==(m["I"]+1,m["P"]+1),
                "VERSION_CONFLICT","Metadata policy changed after snapshot")
    if changed:
        # Stable resource-scoped operation identity; ABC commit also validates V/I.
        oid="de-write-"+digest([p["plugin"],private_scope,s,f,p["body"]["operation_id"]])
        pos,data,total=append_event(raw,doc)
        cmd=insert(m,pos,oid,data)
        out=child(cmd,data,authority_guard=commit_guard,fg_guard=write_fence)
        require(out.get("status")=="COMMITTED","PROTOCOL_ERROR","Managed declaration commit confirmation")
        n=out["manifest"]
        require((n["S"],n["F"],n["I"],n["size"])==(s,f,m["I"]+1,total) and n["V"]!=m["V"],
                "PROTOCOL_ERROR","Managed declaration commit identity")
    if not changed:
        # Linearize coordinate delivery while FG and MainCore writer fences
        # are both held, in the same FG -> MainCore lock order as ABC.
        with store.db(True) as db:
            require(db.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(s,f)).fetchone()==(m["V"],m["I"],m["P"]),
                    "VERSION_CONFLICT","Metadata snapshot changed")
            check_proofs(db)
            with c:
                c.execute("BEGIN IMMEDIATE");commit_guard(c,s,f)
    # Retrieval returns private verified results only after the joint final fence.
    return dict(result=result,diagnostic=dict(task=p["plugin"]+("_T004" if query else "_T003" if instance else "_T002"),status="SUCCESS",
                vu="CHECKED",storage="ABC_MANAGED",changed=changed))
