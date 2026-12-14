"""Managed declaration EC: use existing signed ABC read/update, no direct payload IO.
The caller is MainCore, not a public endpoint. Parent and child grants are
rechecked by the ABC commit fence. No authority lock is held while waiting for FG.
"""
import base64,binascii,hashlib
from common import require,request,Fault
from security_wire import mac
from linker.abc_wire import text_id
from linker.de_managed_declarations import load,append_event,LIMIT
from linker.de_metadata import dispatch_managed,dispatch_instance,dispatch_retrieval,dispatch_maintenance,dispatch_maintenance_recovery,dispatch_watch
from linker.de_instance_wire import elements
from linker.de_abc_read import read_command
from .de_managed_binding import reserved
from linker.managed_wire import digest
from linker.abc_managed_resource import command,insert
from linker.abc_snapshot_pipeline import SnapshotStore
from .abc_beta import execute as abc_execute

def run(c,r,pol,root,authority_db,*,binding,private_scope,session_secret,session_id,guard,normalized,source_guard,rds_owner=None,flow_complete=None,watch_owner=None,watch_expiry=None):
    p=r["payload"];instance=r["operation"]=="de.instance";query=instance and p["action"]=="instance.query";maintain=instance and p["action"]=="instance.maintain";s,f=text_id(binding[1]),text_id(binding[2])
    home=root/"abc-beta"
    require(home.is_dir() and (home/"managed-unified-fixture.sqlite3").is_file()
            and (home/"authority.key").is_file(),"NOT_INITIALIZED","Owner must provision managed resource")
    key=(home/"authority.key").read_bytes();require(len(key)==32,"INVALID_CONFIG","Authority key")
    # Only private manifest geometry here; actual bytes are read through ABC.
    store=SnapshotStore(home,key);m=store.inspect(s,f)
    require(m is not None and 0<m["size"]<=LIMIT,"MAPPING_UNAVAILABLE","Managed declaration snapshot missing")
    require(m.get("binding_token","binary/fixture")=="binary/fixture","UNSUPPORTED_TARGET","Managed declaration binding")
    def child(cmd,data=None,*,authority_guard=guard,fg_guard=None,origin_evidence=False):
        payload=dict(command=cmd)
        if data is not None:payload["data"]=base64.b64encode(data).decode("ascii")
        req=request("MainCore","abc.execute",payload,trace=r["trace_id"])
        req["auth"]=dict(session_id=session_id,tag=mac(session_secret,{"session_id":session_id,"request":req}))
        return abc_execute(c,req,pol,root,authority_db,_de_guard=authority_guard,_fg_guard=fg_guard,_origin_evidence=origin_evidence)
    # Read the authorized snapshot; append only the newly validated event.
    read_id="de-read-"+r["request_id"]
    reply=child(command(m,"READ",read_id))
    require(reply.get("status")=="READ" and reply.get("encoding")=="base64"
            and reply.get("V")==m["V"] and reply.get("ranges")==[[0,m["size"]]],"PROTOCOL_ERROR","Managed declaration read identity")
    try:raw=base64.b64decode(reply["data"],validate=True)
    except (KeyError,ValueError,TypeError,binascii.Error):raise Fault("PROTOCOL_ERROR","Managed declaration encoding") from None
    require(len(raw)==m["size"],"INTEGRITY_ERROR","Managed declaration read length")
    doc=load(raw,p["plugin"],private_scope)
    if p["action"]=="instance.watch.scan":
        from . import de_watch_store as jobs
        import time
        require(watch_owner is not None,"INVALID_CONFIG","Watch partition")
        with store.db(True) as db:
            require(db.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(s,f)).fetchone()==(m["V"],m["I"],m["P"]),
                    "VERSION_CONFLICT","Watch metadata snapshot changed")
            with c:
                c.execute("BEGIN IMMEDIATE");guard(c,s,f)
                candidates,next_cursor=dispatch_watch(p,doc,m["V"],normalized,r["request_id"],lambda:guard(c,s,f))
                count=0;now=time.time()
                for item in candidates:
                    stamps=[]
                    for ss,ff in item["sources"]:
                        source_guard(c,ss,ff)
                        stamp=db.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(ss,ff)).fetchone()
                        stamps.append([ss,ff,stamp])
                    count+=jobs.observe(c,watch_owner,item["id"],item["generation"],stamps,watch_expiry,now=now)
                guard(c,s,f)
                result=dict(scanned=len(candidates),enqueued=count,next=next_cursor)
        return dict(result=result,diagnostic=dict(task=p["plugin"]+"_T006",status="SUCCESS",vu="CHECKED",storage="ABC_MANAGED",changed=False))
    from linker.de_abc_policy import command as metadata_command
    recovered=None
    if maintain:
        from . import de_maintenance as tickets
        ticket_key=(s,f,p["plugin"],private_scope,p["body"]["id"])
        generation=int(p["body"]["expected"]);ticket=r["request_id"]
        ticket_args=(ticket_key,generation,ticket,m["V"])
    with c:
        c.execute("BEGIN IMMEDIATE")
        guard(c,s,f)
        if maintain:
            candidate=tickets.recovery_candidate(c,ticket_key,generation,p["body"]["operation_id"])
            if candidate is not None:
                recovered=dispatch_maintenance_recovery(p,doc,candidate[5],normalized,ticket,lambda:guard(c,s,f))
            if recovered is None:
                get=dict(plugin=p["plugin"],scope=p["scope"],action="instance.get",body=dict(id=p["body"]["id"]))
                old,_=dispatch_instance(get,doc,metadata_command(get,ticket),ticket,lambda:guard(c,s,f))
                require(old["generation"]==generation,"GENERATION_CONFLICT","Maintenance generation changed")
                tickets.begin(c,*ticket_args)
                selected=dict(items=[old],next=None);changed=False
        elif query:
            selected=dispatch_retrieval(p,doc,m["V"],normalized,r["request_id"],lambda:guard(c,s,f))
            changed=False
        else:
            task=dispatch_instance if instance else dispatch_managed
            result,changed=task(p,doc,normalized,r["request_id"],lambda:guard(c,s,f))
    if recovered is not None:
        # Confirm historical operation receipt against the authorized current
        # document; no source bytes or geometry are returned on recovery.
        with store.db(True) as db:
            require(db.execute("SELECT v,i,p FROM head WHERE s=? AND f=?",(s,f)).fetchone()==(m["V"],m["I"],m["P"]),
                    "VERSION_CONFLICT","Metadata snapshot changed")
            with c:
                c.execute("BEGIN IMMEDIATE");guard(c,s,f)
                tickets.recover(c,ticket_key,candidate)
        return dict(result=recovered,diagnostic=dict(task=p["plugin"]+"_T005",status="SUCCESS",vu="CHECKED",storage="ABC_MANAGED",changed=False))
    # Source reads are signed ABC requests, never direct data access. The
    # owner-approved source registry fixes the byte-gap interpretation.
    proofs={}
    maintenance_state=None
    if maintain:
        from .de_retrieval import retrieve
        try:
            verified=retrieve(c,r,store,selected,child,source_guard,proofs,maintenance=True)["items"][0]
            with c:
                c.execute("BEGIN IMMEDIATE")
                guard(c,s,f);tickets.check(c,*ticket_args)
                new=dispatch_maintenance(p,old,verified,normalized,ticket,lambda:guard(c,s,f))
                if new==old["body"]:
                    result=dict(id=old["id"],generation=generation,state="KEEP");maintenance_state="KEEP"
                else:
                    update=dict(plugin=p["plugin"],scope=p["scope"],action="instance.update",
                                body=dict(id=old["id"],expected=generation,operation_id=p["body"]["operation_id"],instance=new))
                    result,changed=dispatch_instance(update,doc,metadata_command(update,ticket),ticket,lambda:guard(c,s,f))
                    require(changed,"OPERATION_CONFLICT","Maintenance operation already applied")
                    tickets.record_plan(c,*ticket_args,p["body"]["operation_id"],digest(["instance.update",update["body"]]))
                    result=dict(result,state="REPAIRED");maintenance_state="REPAIRED"
        except Fault as exc:
            # A denial or unavailable anchor never proves deletion. Persist
            # only an advisory state, no coordinates, data or permission.
            with c:
                c.execute("BEGIN IMMEDIATE");guard(c,s,f)
                tickets.finish(c,*ticket_args,"QUARANTINED" if exc.code=="MAPPING_QUARANTINED" else "RETRY",exc.code)
            raise
    elif query:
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
        if maintain:tickets.check(conn,*ticket_args)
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
                if maintain:tickets.finish(c,*ticket_args,"KEEP","VERIFIED")
                if query and rds_owner is not None:
                    from linker.rds_session import reserve
                    result=reserve(c,rds_owner,p["body"]["rds_session"],result)
                    commit_guard(c,s,f)
                if flow_complete is not None:
                    require(query and rds_owner is None,"INVALID_CONFIG","DFCS read-only flow")
                    result=flow_complete(c,result)
    if maintain and changed:
        # Advisory completion after authoritative FG commit. Crash here
        # leaves PENDING; the next signed tick must reload generation.
        with c:
            try:tickets.finish(c,*ticket_args,"REPAIRED","VERIFIED")
            except Fault:pass
    # Retrieval returns private verified results only after the joint final fence.
    return dict(result=result,diagnostic=dict(task=p["plugin"]+("_T005" if maintain else "_T004" if query else "_T003" if instance else "_T002"),status="SUCCESS",
                vu="CHECKED",storage="ABC_MANAGED",changed=changed))
