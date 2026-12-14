"""MainCore declaration admission, trusted-local opt-in beta.
No owner provisioning/instance/retrieval endpoint. Never accept caller grants.
"""
import datetime,json,time
from common import require,Fault
from security_wire import mask
from linker.managed_wire import digest
from linker.de_metadata_wire import validate
from linker.de_metadata import dispatch
from linker.de_abc_policy import command as normalize_command,authorize
from .security import schema
from .abc_admission import authenticate
from .de_managed_binding import schema as binding_schema,binding,target_schema,check_target

def grant_schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_metadata_grant(
      eid TEXT NOT NULL,tecc TEXT NOT NULL,plugin TEXT NOT NULL,scope TEXT NOT NULL,
      policy_version INTEGER NOT NULL,declaration_rwxd TEXT NOT NULL,instance_rwxd TEXT NOT NULL,
      PRIMARY KEY(eid,tecc,plugin,scope))""")

def execute(c,r,pol,root,authority_db=None,*,_flow_guard=None,_flow_complete=None,_watch_guard=None):
    require(pol.get("de_beta_enabled") is True,"FEATURE_DISABLED","DE beta disabled")
    require(r.get("target")=="MainCore" and r.get("operation") in ("de.declaration","de.instance"),"ACCESS_DENIED","DE route")
    instance=r["operation"]=="de.instance"
    require(type(r.get("auth")) is dict,"AUTH_REQUIRED","DE signed request required")
    p=r["payload"]
    if instance:
        from linker.de_instance_wire import validate as instance_validate
        require(pol.get("de_instance_enabled") is True,"FEATURE_DISABLED","Managed instance disabled")
        need=instance_validate(p)
        if p["action"]=="instance.maintain":require(pol.get("de_maintenance_enabled") is True,"FEATURE_DISABLED","Maintenance disabled")
        if p["action"]=="instance.query":require(pol.get("de_retrieval_enabled") is True,"FEATURE_DISABLED","Retrieval disabled")
    else:need=validate(p)
    from linker.rds_session_wire import ACTIONS as RDS_ACTIONS
    from linker.de_watch_wire import ACTIONS as WATCH_ACTIONS
    watch=instance and p["action"] in WATCH_ACTIONS
    if watch or _watch_guard is not None:require(pol.get("de_watch_enabled") is True,"FEATURE_DISABLED","Watch disabled")
    from linker.de_dfcs_wire import ACTIONS as DFCS_ACTIONS
    flow=instance and p["action"] in DFCS_ACTIONS
    if flow or _flow_guard is not None:require(pol.get("de_dfcs_enabled") is True,"FEATURE_DISABLED","Managed DFCS disabled")
    rds_control=instance and p["action"] in RDS_ACTIONS
    rds_query=instance and p["action"]=="instance.query" and "rds_session" in p["body"]
    rds=rds_control or rds_query
    if rds:require(pol.get("de_rds_enabled") is True,"FEATURE_DISABLED","RDS disabled")
    schema(c);grant_schema(c);binding_schema(c);target_schema(c)
    if instance and p["action"]=="instance.maintain":
        from .de_maintenance import schema as maintenance_schema
        maintenance_schema(c)
    if watch:
        from .de_watch_store import schema as watch_schema
        watch_schema(c)
    if flow:
        from linker.de_dfcs import schema as flow_schema
        flow_schema(c)
    if rds:
        from linker.rds_session import schema as rds_schema
        rds_schema(c)
    c.commit()
    started=time.monotonic()
    def authority(conn):
        current=conn.execute("SELECT val FROM policy WHERE key='active'").fetchone()
        require(current is not None,"POLICY_CHANGED","Authority unavailable")
        live=json.loads(current[0])
        require(live.get("de_beta_enabled") is True and live["policy_version"]==pol["policy_version"],"POLICY_CHANGED","DE policy changed")
        sid,rid,trace,row,env=authenticate(conn,r,live)
        grant=conn.execute("SELECT policy_version,declaration_rwxd,instance_rwxd FROM de_metadata_grant WHERE eid=? AND tecc=? AND plugin=? AND scope=?",(row[0],env[1],p["plugin"],p["scope"])).fetchone()
        require(grant is not None and grant[0]==live["policy_version"],"ACCESS_DENIED","DE metadata scope not granted")
        cap=mask(row[2])&mask(live["max_rwxd"])&0b1101
        authorize(grant[2] if instance else grant[1],need,cap)
        if instance and p["action"]=="instance.maintain":
            require(live.get("de_maintenance_enabled") is True,"FEATURE_DISABLED","Maintenance disabled")
            authorize(grant[2],8,cap)
        if instance:
            require(live.get("de_instance_enabled") is True and live.get("de_managed_only") is True,"FEATURE_DISABLED","Managed instance disabled")
        if instance and p["action"]=="instance.query":require(live.get("de_retrieval_enabled") is True,"FEATURE_DISABLED","Retrieval disabled")
        if watch or _watch_guard is not None:
            require(live.get("de_watch_enabled") is True and live.get("de_maintenance_enabled") is True,"FEATURE_DISABLED","Watch disabled")
            authorize(grant[2],13,cap)
        if flow or _flow_guard is not None:
            require(live.get("de_dfcs_enabled") is True and live.get("de_retrieval_enabled") is True,"FEATURE_DISABLED","Managed DFCS disabled")
        if rds:
            require(live.get("de_rds_enabled") is True and live.get("de_retrieval_enabled") is True,"FEATURE_DISABLED","RDS disabled")
        bound=binding(conn,row[0],env[1],p["plugin"],p["scope"])
        managed=live.get("de_managed_only") is True
        require((bound is None and not managed) or
                (bound is not None and managed and bound[0]==live["policy_version"]),
                "NOT_INITIALIZED","Managed declaration binding required or unavailable")
        return sid,rid,trace,row[0],env[1],grant,row[3],bound
    def audit(kind,code,task=None):
        ts=datetime.datetime.now(datetime.timezone.utc).isoformat()
        c.execute("INSERT INTO logs(ts,event,body) VALUES(?,?,?)",(ts,kind,json.dumps(dict(type=kind,timestamp=ts,account=pol["principal"],operation=r["operation"],plugin=p["plugin"],action=p["action"],status=code,task=task,elapsed_ms=round((time.monotonic()-started)*1000,3),request_id=rid,trace_id=trace,rwxd=f"{need:04b}"))))
    sid=rid=trace=None
    try:
        # Commit admission separately: process failure is not automatic replay.
        with c:
            c.execute("BEGIN IMMEDIATE")
            initial=authority(c)
            sid,rid,trace,eid,tecc,grant,expiry,bound=initial
            require(not c.execute("SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone(),"REPLAY_DENIED","DE request already accepted")
            require(c.execute("SELECT count(*) FROM accepted_requests WHERE sid=?",(sid,)).fetchone()[0]<4096,"RESOURCE_LIMIT","Session request quota")
            c.execute("INSERT INTO accepted_requests VALUES(?,?,?,?,?)",(sid,rid,trace,r["operation"],expiry))
            deadline=min(expiry,time.time()+30)
        def verify_parent(conn):
            if _flow_guard is not None:_flow_guard(conn)
            if _watch_guard is not None:_watch_guard(conn)
            require(time.time()<deadline,"PERMIT_EXPIRED","DE authority deadline")
            require(authority(conn)==initial,"ACCESS_DENIED","DE authority changed")
            accepted=conn.execute("SELECT trace,operation FROM accepted_requests WHERE sid=? AND rid=?",(sid,rid)).fetchone()
            require(accepted==(trace,r["operation"]),"ACCESS_DENIED","DE admission receipt missing")
        private_scope=digest([eid,tecc,p["scope"]])
        watch_owner=None
        if watch:
            from .de_watch import owner,run as run_watch
            require(bound is not None and callable(authority_db),"NOT_INITIALIZED","Watch binding required")
            watch_owner=owner(sid,eid,tecc,pol["policy_version"],p["plugin"],p["scope"],bound)
            if p["action"]!="instance.watch.scan":
                return run_watch(c,r,pol,root,authority_db,watch_owner,initial,verify_parent,audit,execute)
        if flow:
            from .de_dfcs import run as run_flow
            require(bound is not None and callable(authority_db),"NOT_INITIALIZED","Managed DFCS binding required")
            return run_flow(c,r,pol,root,authority_db,initial,verify_parent,audit,execute)
        rds_owner=None
        if rds:
            from linker.rds_session import owner,execute as rds_execute
            require(bound is not None,"NOT_INITIALIZED","RDS requires managed resource")
            rds_owner=owner(sid,eid,tecc,pol["policy_version"],p["plugin"],p["scope"],bound)
            if rds_control:
                with c:
                    c.execute("BEGIN IMMEDIATE");verify_parent(c)
                    result=rds_execute(c,rds_owner,p["action"],p["body"],expiry)
                    verify_parent(c)
                    audit("VU_NORMAL","SUCCESS","RDS_T003")
                    return dict(result=result,diagnostic=dict(task="RDS_T003",status="SUCCESS",vu="CHECKED"))
        normalized=normalize_command(p,rid)
        if bound is not None:
            require(callable(authority_db),"INVALID_CONFIG","Managed declaration authority DB")
            from .de_managed import run
            def guard(conn,s,f):
                verify_parent(conn)
                require((s,f)==(bound[1],bound[2]),"ACCESS_DENIED","DE child resource mismatch")
            def source_guard(conn,s,f):
                verify_parent(conn)
                require(instance,"ACCESS_DENIED","Instance route only")
                check_target(conn,eid,tecc,p["plugin"],p["scope"],pol["policy_version"],s,f)
            with c:
                c.execute("BEGIN IMMEDIATE")
                guard(c,bound[1],bound[2])
                if rds_query:
                    from linker.rds_session import preflight
                    preflight(c,rds_owner,p["body"]["rds_session"])
                _,_,_,row,_=authenticate(c,r,pol)
                secret=row[1]
            # No MainCore writer lock while executing the child ABC pipeline.
            result=run(c,r,pol,root,authority_db,binding=bound,private_scope=private_scope,
                       session_secret=secret,session_id=sid,guard=guard,normalized=normalized,source_guard=source_guard,rds_owner=rds_owner,flow_complete=_flow_complete,watch_owner=watch_owner,watch_expiry=expiry)
            with c:
                audit("VU_NORMAL","SUCCESS",result["diagnostic"]["task"])
            return result
        require(not instance,"NOT_INITIALIZED","Instance requires managed resource")
        with c:
            c.execute("BEGIN IMMEDIATE")
            def fence():verify_parent(c)
            fence()
            target=root/"de-metadata"
            target.mkdir(mode=0o700,exist_ok=True)
            result=dispatch(p,private_scope,target,fence,normalized,rid)
            audit("VU_NORMAL","SUCCESS",result["diagnostic"]["task"])
            return result
    except Fault as exc:
        with c:audit("VU_WARNING",exc.code)
        raise
