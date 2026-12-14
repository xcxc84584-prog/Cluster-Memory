"""G APM isolated authority fixture: atomic provenance, policy and CRUD.
No live route. All fixture_* methods are trusted test setup only, not agent APIs.
"""
import hashlib,json,time
from collections import OrderedDict
from common import require
from linker.abc_wire import exact,text_id
from linker.managed_wire import digest,number,MAX_BLOB,MAX_RECORDS
from linker.abc_permit_fixture import issue,verify
from .managed_policy_epoch import EpochGuard
from .managed_nodes import Port
from .managed_cached_port import CachedPort
from .managed_stage_kernel import seal as seal_tag,open_seal,blobs as check_blobs,STAGE_LIMIT,ACTIVE_LIMIT,TTL
def transaction_clock(now,clock=None):
    # Offline synthetic clocks remain supported. Real runtime passes its own clock.
    base=time.monotonic()
    return clock if clock is not None else lambda:now+int(time.monotonic()-base)
class APMStore(EpochGuard):
    def __init__(self,root,key):
        super().__init__(root,key)
        with self.db(True) as c:
            c.execute("CREATE TABLE IF NOT EXISTS apm_session(s TEXT,f TEXT,actor TEXT,session TEXT,ceiling TEXT,can_create INTEGER,PRIMARY KEY(s,f,actor,session))")
            c.execute("CREATE TABLE IF NOT EXISTS apm_resource(s TEXT,f TEXT,creator TEXT,taken INTEGER,PRIMARY KEY(s,f))")
            c.execute("CREATE TABLE IF NOT EXISTS apm_origin(s TEXT,f TEXT,o INTEGER,body TEXT,hash TEXT,PRIMARY KEY(s,f,o))")
            c.execute("CREATE TABLE IF NOT EXISTS apm_gap(s TEXT,f TEXT,v TEXT,pos INTEGER,permission TEXT,PRIMARY KEY(s,f,v,pos))")
            c.execute("CREATE TABLE IF NOT EXISTS apm_stage(id TEXT PRIMARY KEY,op TEXT UNIQUE NOT NULL,actor TEXT NOT NULL,session TEXT NOT NULL,state TEXT NOT NULL,body TEXT NOT NULL,seal TEXT NOT NULL,result_v TEXT)")
            c.execute("CREATE TABLE IF NOT EXISTS apm_reservation(s TEXT,f TEXT,next INTEGER NOT NULL,PRIMARY KEY(s,f))")
            c.execute("CREATE TABLE IF NOT EXISTS apm_audit(id INTEGER PRIMARY KEY,s TEXT,f TEXT,event TEXT,actor TEXT,epoch INTEGER,detail TEXT)")
            c.execute("CREATE TABLE IF NOT EXISTS apm_owner_authority(slot INTEGER PRIMARY KEY CHECK(slot=1),deployment TEXT NOT NULL,epoch INTEGER NOT NULL,pubkey BLOB NOT NULL,active INTEGER NOT NULL CHECK(active IN (0,1)))")
            c.execute("CREATE TABLE IF NOT EXISTS apm_owner_receipt(nonce TEXT PRIMARY KEY,body_digest TEXT NOT NULL,epoch INTEGER NOT NULL,expires INTEGER NOT NULL)")
    def owner_approval(self,body,signature,verify_owner,transition,tree_factory,clock):
        """Trusted internal EC only. No request route or authority provisioning."""
        from linker.apm_owner_wire import validate
        require(type(body) is dict,"INVALID_REQUEST","Owner approval object")
        body=dict(body)
        validate(body,signature)
        s,f,o=body["S"],body["F"],number(body["origin"])
        start,end=number(body["start"]),number(body["end"])
        with self.db(True) as c:
            authority=c.execute("SELECT deployment,epoch,pubkey,active FROM apm_owner_authority WHERE slot=1").fetchone()
            verify_owner(body,signature,authority,clock)
            require(not c.execute("SELECT 1 FROM apm_owner_receipt WHERE nonce=?",(body["nonce"],)).fetchone(),"REPLAY","Owner approval consumed")
            m=self._get(c,s,f)
            require(m is not None and m["V"]==body["V"] and m["I"]==number(body["I"]) and m["P"]==number(body["P"]),
                    "VERSION_CONFLICT","Owner approval manifest CAS")
            require(m["size"]<=1<<20,"RESOURCE_LIMIT","Owner approval managed List budget")
            b=self._record(c,s,f,o)
            require(b["source"]=="external","ACCESS_DENIED","Owner approval external origin only")
            require(end<=b["length"],"OUT_OF_BOUNDS","Owner approval origin interval")
            tree=tree_factory(Port(c,readonly=True))
            spans=tree.spans(m["root"],0,m["size"])
            cursor=start
            for lo,hi in sorted((e["origin_offset"],e["origin_offset"]+e["length"]) for e in spans if e["origin"]==o):
                if hi<=cursor:continue
                if lo>cursor:break
                cursor=max(cursor,hi)
                if cursor>=end:break
            require(cursor>=end,"MAPPING_UNAVAILABLE","Owner approval requires live origin range")
            b["rows"]=transition(b["rows"],b["length"],start,end,body["permission"],"owner",b["creator"],True)
            self._write(c,s,f,b)
            c.execute("UPDATE apm_resource SET taken=1 WHERE s=? AND f=?",(s,f))
            p=self._epoch(c,s,f)
            c.execute("INSERT INTO apm_owner_receipt VALUES(?,?,?,?)",(body["nonce"],digest(body),p,body["expires"]))
            self._audit(c,s,f,"OWNER_APPROVAL","owner",p,body)
            verify_owner(body,signature,authority,clock)
            return dict(status="COMMITTED",S=s,F=f,V=m["V"],I=m["I"],P=p,origin=o,permission=body["permission"])
    def owner_gap(self,body,signature,verify_gap,clock):
        """Trusted owner only; grant one exact current-version insertion gap."""
        from linker.apm_owner_wire import validate_gap
        require(type(body) is dict,"INVALID_REQUEST","Owner gap object")
        body=dict(body);validate_gap(body,signature)
        s,f,pos=body["S"],body["F"],number(body["position"])
        with self.db(True) as c:
            authority=c.execute("SELECT deployment,epoch,pubkey,active FROM apm_owner_authority WHERE slot=1").fetchone()
            verify_gap(body,signature,authority,clock)
            require(not c.execute("SELECT 1 FROM apm_owner_receipt WHERE nonce=?",(body["nonce"],)).fetchone(),"REPLAY","Owner approval consumed")
            m=self._get(c,s,f)
            require(m is not None and (m["V"],m["I"],m["P"])==(body["V"],number(body["I"]),number(body["P"])),
                    "VERSION_CONFLICT","Owner gap manifest CAS")
            require(m["size"]<=1<<20 and 0<=pos<=m["size"],"OUT_OF_BOUNDS","Owner gap position")
            c.execute("INSERT INTO apm_gap VALUES(?,?,?,?,?) ON CONFLICT(s,f,v,pos) DO UPDATE SET permission=excluded.permission",
                      (s,f,m["V"],pos,body["permission"]))
            p=self._epoch(c,s,f)
            c.execute("INSERT INTO apm_owner_receipt VALUES(?,?,?,?)",(body["nonce"],digest(body),p,body["expires"]))
            self._audit(c,s,f,"OWNER_GAP","owner",p,body)
            verify_gap(body,signature,authority,clock)
            return dict(status="COMMITTED",S=s,F=f,V=m["V"],I=m["I"],P=p,position=pos,permission=body["permission"])
    def edit(self,*a,**kw):require(False,"UNSUPPORTED_OPERATION","Use APM fixture EC")
    def read(self,*a,**kw):require(False,"UNSUPPORTED_OPERATION","Use APM fixture EC")
    def guarded_read(self,*a,**kw):require(False,"UNSUPPORTED_OPERATION","Use APM fixture EC")
    def guarded_commit(self,*a,**kw):require(False,"UNSUPPORTED_OPERATION","Use APM fixture EC")
    def _epoch(self,c,s,f):
        m=self._get(c,s,f);require(m is not None,"MAPPING_UNAVAILABLE","Resource missing")
        require(m["P"]<2**53-1,"VERSION_OVERFLOW","Policy generation")
        p=m["P"]+1;c.execute("UPDATE head SET p=? WHERE s=? AND f=?",(p,s,f));return p
    def _audit(self,c,s,f,event,actor,p,detail):
        c.execute("INSERT INTO apm_audit(s,f,event,actor,epoch,detail) VALUES(?,?,?,?,?,?)",(s,f,event,actor,p,digest(detail)))
    def fixture_session(self,s,f,actor,session,ceiling,can_create=False):
        for x in (s,f,actor,session):text_id(x)
        require(type(ceiling) is str and len(ceiling)==4 and set(ceiling)<={"0","1"} and type(can_create) is bool,"INVALID_PERMISSION","Session ceiling")
        with self.db(True) as c:
            c.execute("INSERT INTO apm_session VALUES(?,?,?,?,?,?) ON CONFLICT(s,f,actor,session) DO UPDATE SET ceiling=excluded.ceiling,can_create=excluded.can_create",(s,f,actor,session,ceiling,int(can_create)))
            if self._get(c,s,f):self._epoch(c,s,f)
    def _session(self,c,s,f,actor,session):
        r=c.execute("SELECT ceiling,can_create FROM apm_session WHERE s=? AND f=? AND actor=? AND session=?",(s,f,actor,session)).fetchone()
        require(r is not None,"ACCESS_DENIED","Session/resource not enrolled");return r
    def fixture_request(self,actor,session,raw,now):
        return issue(self._fixture_key,dict(purpose="apm-request/1",actor=actor,session=session,request_digest=digest(raw)),now)
    def fixture_source(self,actor,session,raw,data,source,now):
        require(source in ("generated","external"),"INVALID_REQUEST","Source class")
        return issue(self._fixture_key,dict(purpose="apm-source/1",actor=actor,session=session,request_digest=digest(raw),payload=hashlib.sha256(data).hexdigest(),source=source),now)
    def _nonce(self,c,nonce):
        require(c.execute("SELECT 1 FROM fixture_nonce WHERE nonce=?",(nonce,)).fetchone() is None,"REPLAY","APM credential consumed")
    def _consume(self,c,nonce,op):
        c.execute("INSERT INTO fixture_nonce VALUES(?,?)",(nonce,op))
    def _record(self,c,s,f,o):
        r=c.execute("SELECT body,hash FROM apm_origin WHERE s=? AND f=? AND o=?",(s,f,o)).fetchone()
        require(r is not None,"MAPPING_UNAVAILABLE","Origin provenance missing")
        b=json.loads(r[0]);require(digest(b)==r[1] and b["origin"]==o,"HASH_MISMATCH","Origin provenance");return b
    def _write(self,c,s,f,b,new=False):
        q=json.dumps(b,sort_keys=True);h=digest(b)
        if new:c.execute("INSERT INTO apm_origin VALUES(?,?,?,?,?)",(s,f,b["origin"],q,h))
        else:c.execute("UPDATE apm_origin SET body=?,hash=? WHERE s=? AND f=? AND o=?",(q,h,s,f,b["origin"]))
    def fixture_record(self,s,f,o):
        with self.db() as c:return self._record(c,s,f,o)
    def fixture_takeover(self,s,f,o,start,end,permission,transition):
        with self.db(True) as c:
            b=self._record(c,s,f,o)
            b["rows"]=transition(b["rows"],b["length"],start,end,permission,"user",b["creator"],True)
            self._write(c,s,f,b);c.execute("UPDATE apm_resource SET taken=1 WHERE s=? AND f=?",(s,f))
            p=self._epoch(c,s,f);self._audit(c,s,f,"USER_TAKEOVER","user",p,[o,start,end,permission]);return p
    def fixture_gap(self,s,f,pos,permission,parse):
        parse(permission)
        with self.db(True) as c:
            m=self._get(c,s,f);require(m is not None and 0<=number(pos)<=m["size"],"OUT_OF_BOUNDS","Gap")
            c.execute("INSERT INTO apm_gap VALUES(?,?,?,?,?) ON CONFLICT(s,f,v,pos) DO UPDATE SET permission=excluded.permission",(s,f,m["V"],number(pos),permission))
            return self._epoch(c,s,f)
    def configure(self,actor,session,raw,token,transition,now,clock=None):
        tick=transaction_clock(now,clock)
        exact(raw,("S","F","origin","start","end","permission","P"))
        s,f,o=raw["S"],raw["F"],number(raw["origin"])
        with self.db(True) as c:
            self._session(c,s,f,actor,session);m=self._get(c,s,f)
            require(m is not None and number(raw["P"])==m["P"],"VERSION_CONFLICT","APM policy CAS")
            claims=dict(purpose="apm-request/1",actor=actor,session=session,request_digest=digest(raw))
            nonce=verify(self._fixture_key,token,claims,tick());self._nonce(c,nonce)
            b=self._record(c,s,f,o)
            require(b["source"]=="generated" and b["creator"]==actor,"ACCESS_DENIED","Not self-generated")
            b["rows"]=transition(b["rows"],b["length"],raw["start"],raw["end"],raw["permission"],actor,b["creator"],False)
            self._write(c,s,f,b);p=self._epoch(c,s,f);self._consume(c,nonce,"apm-configure");self._audit(c,s,f,"AGENT_CONFIGURE",actor,p,raw)
            require(verify(self._fixture_key,token,claims,tick())==nonce,"INVALID_PERMIT","Configuration credential changed");return p
    def _decision(self,d):
        require(d=="ELIGIBLE","APPROVAL_REQUIRED" if d=="PENDING" else "ACCESS_DENIED","APM scope denied")
    def _check(self,c,s,f,rows,need,cap,actor,policy):
        own=True;cache=OrderedDict()
        for e in rows:
            o=e["origin"]
            if o in cache:b=cache[o];cache.move_to_end(o)
            else:
                b=self._record(c,s,f,o);cache[o]=b
                if len(cache)>getattr(self,"_origin_cache_entries",8):cache.popitem(last=False)
            a=e["origin_offset"];z=a+e["length"]
            self._decision(policy(b["rows"],b["length"],a,z,need,cap,actor,b["creator"]))
            own=own and b["source"]=="generated" and b["creator"]==actor and not any(r["taken"] and r["start"]<z and r["end"]>a for r in b["rows"])
        return own
    def _gap(self,c,s,f,m,pos,cap,actor,tree,policy,normal):
        # Explicit revision-bound user grant; otherwise both existing neighbours
        # must be the actor's own active generated scope with W.
        r=c.execute("SELECT permission FROM apm_gap WHERE s=? AND f=? AND v=? AND pos=?",(s,f,m["V"],pos)).fetchone()
        neighbours=tree.spans(m["root"],max(0,pos-1),min(m["size"],pos+1))
        if r:
            self._decision(normal(r[0],"0100",cap));return False
        if neighbours:
            require(self._check(c,s,f,neighbours,"0100",cap,actor,policy),"ACCESS_DENIED","Explicit user gap grant required")
            return True
        owner=c.execute("SELECT creator,taken FROM apm_resource WHERE s=? AND f=?",(s,f)).fetchone()
        require(owner==(actor,0) and int(cap,2)&4,"ACCESS_DENIED","Empty resource gap");return True
    def execute(self,actor,session,raw,token,data,source_token,now,normalize,locate,read_plan,multi_plan,tree_factory,planner,verifier,policy,normal,initial,hook=None,stage_id=None,final_token=None,compact_plan=None,cache_nodes=True,clock=None):
        tick=transaction_clock(now,clock)
        started=time.perf_counter_ns();command=normalize(raw);op=command["operation"];t=command["target"]
        if stage_id is not None:
            text_id(stage_id);require(op in ("INSERT","UPDATE","DELETE"),"UNSUPPORTED_OPERATION","Staging existing resource mutation only")
        else:require(final_token is None,"INVALID_REQUEST","Stage token without ID")
        require(op in ("CREATE","INSERT","READ","UPDATE","DELETE"),"UNSUPPORTED_OPERATION","APM CRUD only")
        if op=="CREATE":
            require(t["kind"]=="filename" and t["scope"]=="whole","INVALID_REQUEST","CREATE target");s,f=t["storage"],t["name"]
        else:
            require(t["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Coordinate range");s,f=t["start"]["S"],t["start"]["F"]
        oid=command["operation_id"]
        with self.db(True) as c:
            cap,create=self._session(c,s,f,actor,session)
            now=tick();claims=dict(purpose="apm-request/1",actor=actor,session=session,request_digest=digest(raw))
            nonce=verify(self._fixture_key,token,claims,now);self._nonce(c,nonce)
            def final_check(source_claims=None,source_nonce=None,stage=None,stage_nonce=None):
                t=tick();require(verify(self._fixture_key,token,claims,t)==nonce,"INVALID_PERMIT","Request credential changed")
                if source_nonce is not None:require(verify(self._fixture_key,source_token,source_claims,t)==source_nonce,"INVALID_PERMIT","Source credential changed")
                if stage is not None:
                    require(t<stage["expires"],"STAGE_UNAVAILABLE","Stage expired")
                    if stage_nonce is not None:require(verify(self._fixture_key,final_token,self._stage_claims(stage),t)==stage_nonce,"INVALID_PERMIT","Stage credential changed")
                return t
            m=self._get(c,s,f);port=CachedPort(c,getattr(self,"_node_cache_entries",512),getattr(self,"_node_cache_budget",2<<20),readonly=op=="READ") if cache_nodes else Port(c,readonly=op=="READ");tree=tree_factory(port);own=True;compact=False
            sealed=None;final_nonce=None
            if stage_id is not None:
                row=c.execute("SELECT id,actor,session,state,body,seal FROM apm_stage WHERE id=? OR op=?",(stage_id,oid)).fetchall()
                if row:
                    require(len(row)==1 and tuple(row[0][:3])==(stage_id,actor,session),"ACCESS_DENIED","Stage ownership or identity")
                    r=row[0];sealed=open_seal(self._fixture_key,"apm",r[4],r[5])
                    require(r[3]=="SEALED" and now<sealed["expires"],"STAGE_UNAVAILABLE","Stage terminal or expired")
                    require((sealed["stage_id"],sealed["operation_id"],sealed["S"],sealed["F"],sealed["actor"],sealed["session"])==(stage_id,oid,s,f,actor,session),"HASH_MISMATCH","Stage identity")
                    require(sealed["request"]==digest(raw) and sealed["request_token"]==digest(token) and sealed["source_token"]==digest(source_token),"INVALID_PERMIT","Stage request binding")
                    require(m is not None and sealed["base"]=={k:m[k] for k in ("V","I","P")},"VERSION_CONFLICT","Stage base changed")
                    if final_token is not None:
                        final_nonce=verify(self._fixture_key,final_token,self._stage_claims(sealed),now);self._nonce(c,final_nonce)
                else:require(final_token is None,"STAGE_UNAVAILABLE","Stage missing")
            else:require(not c.execute("SELECT 1 FROM apm_stage WHERE op=?",(oid,)).fetchone(),"OPERATION_CONFLICT","Operation reserved by stage")
            if op=="CREATE":
                require(create and int(cap,2)&4,"ACCESS_DENIED","CREATE grant required")
                require(m is None,"VERSION_CONFLICT","Resource exists")
                n0=number(command["data_ref"]["bytes"]) if "data_ref" in command else 0
                if not n0 and "data_ref" in command:require(command["data_ref"]["sha256"]==hashlib.sha256(b"").hexdigest(),"HASH_MISMATCH","Empty CREATE hash")
                edit=dict(S=s,F=f,operation_id=oid,expected=None,p=0,d=0,bytes=n0,blob=command["data_ref"]["sha256"] if n0 else None)
            else:
                require(m is not None,"MAPPING_UNAVAILABLE","Resource missing")
                a=self._get(c,s,f,t["start"]["V"])
                def triples(v):return [[e["origin"],e["origin_offset"],e["length"]] for e in tree.spans(v["root"],0,v["size"])]
                compact=compact_plan is not None and (command["location_code"] in ("00","01") or a["V"]==m["V"])
                if compact:
                    require(tree.stats(m["root"])[0]==m["size"],"HASH_MISMATCH","Current root summary")
                    ctx=dict(command=command,anchor=a,current=m)
                else:
                    current_extents=triples(m)
                    ctx=dict(command=command,anchor=a,current=m,old_extents=current_extents if a["V"]==m["V"] else triples(a),current_extents=current_extents)
                if op=="READ":
                    require(data==b"" and source_token is None,"INVALID_REQUEST","READ payload forbidden")
                    q=(compact_plan(ctx) if compact else read_plan(ctx));rr=q["ranges"];rows=[]
                    for x,y in rr:rows.extend(tree.spans(m["root"],x,y))
                    self._check(c,s,f,rows,"1000",cap,actor,policy)
                    out=bytearray();last=None;blob=None;fetches=0
                    for e in rows:
                        if last!=e["blob"]:
                            b=c.execute("SELECT data FROM blobs WHERE id=?",(e["blob"],)).fetchone()
                            require(b is not None and hashlib.sha256(b[0]).hexdigest()==e["blob"],"HASH_MISMATCH","Blob")
                            last=e["blob"];blob=b[0];fetches+=1
                        x=e["blob_offset"];z=x+e["length"];require(z<=len(blob),"HASH_MISMATCH","Blob range");out.extend(blob[x:z])
                    require(len(out)==sum(y-x for x,y in rr)<=MAX_BLOB,"HASH_MISMATCH","READ size")
                    self._consume(c,nonce,oid);self._audit(c,s,f,"READ",actor,m["P"],q)
                    if hook:hook("before_commit")
                    final_check()
                    return dict(status="READ",data=bytes(out),V=m["V"],ranges=rr,metrics=dict(blob_fetches=fetches,extent_count=len(rows),compact=compact,node_cache_hits=getattr(port,"hits",0),node_cache_misses=getattr(port,"misses",0),elapsed_ns=time.perf_counter_ns()-started))
                q=(compact_plan(ctx) if compact else multi_plan(ctx) if op=="DELETE" and command["location_code"]=="11" else locate(ctx));edit=q["edit"]
                require(edit["expected"]=={k:m[k] for k in ("V","I","P")},"VERSION_CONFLICT","CAS")
                if op!="INSERT":
                    rr=edit.get("ranges",[[edit["p"],edit["p"]+edit["d"]]]);rows=[]
                    for x,y in rr:rows.extend(tree.spans(m["root"],x,y))
                    own=self._check(c,s,f,rows,"0101" if op=="UPDATE" else "0001",cap,actor,policy)
                if op in ("INSERT","UPDATE"):own=self._gap(c,s,f,m,edit["p"],cap,actor,tree,policy,normal) and own
            require(not c.execute("SELECT 1 FROM receipts WHERE op=?",(oid,)).fetchone(),"REPLAY","Operation committed")
            n=edit["bytes"];require(type(data) is bytes and len(data)==n<=MAX_BLOB,"RESOURCE_LIMIT","Payload size")
            h=hashlib.sha256(data).hexdigest() if n else None
            require(edit["blob"]==h,"HASH_MISMATCH","Payload hash")
            source="external";sn=None;source_claims=None
            if n or (op=="CREATE" and source_token is not None):
                require(type(source_token) is dict and type(source_token.get("body")) is dict,"ACCESS_DENIED","Trusted source evidence required")
                source=source_token["body"].get("source");require(source in ("generated","external"),"ACCESS_DENIED","Source class")
                source_claims=dict(purpose="apm-source/1",actor=actor,session=session,request_digest=digest(raw),payload=hashlib.sha256(data).hexdigest(),source=source)
                sn=verify(self._fixture_key,source_token,source_claims,tick())
                self._nonce(c,sn);require(sn!=nonce,"REPLAY","Source token reused")
            else:require(source_token is None,"INVALID_REQUEST","Unexpected source evidence")
            require(c.execute("SELECT count(*) FROM versions").fetchone()[0]<MAX_RECORDS,"RESOURCE_LIMIT","Version quota")
            seq=c.execute("SELECT next FROM apm_reservation WHERE s=? AND f=?",(s,f)).fetchone()
            origin=sealed["origin"] if sealed else max(m["next_origin"] if m else 1,seq[0] if seq else 1)
            require(origin<2**53-1,"RESOURCE_LIMIT","Origin budget");self._stage(c,data,h)
            planned=sealed is None
            out=sealed["candidate"] if sealed else planner(port,m,edit,origin)
            candidate_rows=verifier(port,m if m else dict(root=None,size=0),edit,origin,out)
            check_blobs(c,candidate_rows)
            if not m:
                c.execute("INSERT INTO apm_resource VALUES(?,?,?,?)",(s,f,actor,int(source!="generated")))
            if stage_id is not None and final_token is None:
                if sealed is None:
                    require(c.execute("SELECT count(*) FROM apm_stage").fetchone()[0]<STAGE_LIMIT,"RESOURCE_LIMIT","Stage records")
                    require(c.execute("SELECT count(*) FROM apm_stage WHERE state=\'SEALED\'").fetchone()[0]<ACTIVE_LIMIT,"RESOURCE_LIMIT","Active stage budget")
                    if n:c.execute("INSERT INTO apm_reservation VALUES(?,?,?) ON CONFLICT(s,f) DO UPDATE SET next=excluded.next",(s,f,origin+1))
                    sealed=dict(stage_id=stage_id,operation_id=oid,S=s,F=f,actor=actor,session=session,base=edit["expected"],request=digest(raw),request_token=digest(token),source_token=digest(source_token),edit_digest=digest(edit),origin=origin,candidate=out,expires=now+TTL)
                    c.execute("INSERT INTO apm_stage VALUES(?,?,?,?,?,?,?,NULL)",(stage_id,oid,actor,session,"SEALED",json.dumps(sealed,sort_keys=True),seal_tag(self._fixture_key,"apm",sealed)))
                else:require(sealed["edit_digest"]==digest(edit),"INVALID_PERMIT","Stage edit changed")
                if hook:hook("before_seal")
                checked=final_check(source_claims,sn,sealed)
                return dict(status="SEALED",stage_digest=digest(sealed),candidate=out,token=issue(self._fixture_key,self._stage_claims(sealed),checked),metrics=dict(planner_calls=int(planned),elapsed_ns=time.perf_counter_ns()-started))
            if sealed:require(sealed["edit_digest"]==digest(edit) and final_nonce is not None and final_nonce not in (nonce,sn),"INVALID_PERMIT","Stage edit or nonce")
            epoch=m["P"] if m else 0
            if n:
                managed=own and source=="generated"
                rows=initial(n) if managed else [dict(start=0,end=n,permission="0000_allow",taken=True)]
                self._write(c,s,f,dict(origin=origin,length=n,creator=actor if source=="generated" else None,source=source,rows=rows),True)
                if not managed:c.execute("UPDATE apm_resource SET taken=1 WHERE s=? AND f=?",(s,f))
                epoch+=1
            require(epoch<2**53,"VERSION_OVERFLOW","Policy generation")
            cmd=digest(edit);v=digest([s,f,cmd])
            result=dict(S=s,F=f,V=v,I=m["I"]+1 if m else 0,P=epoch,parentV=m["V"] if m else None,operation_id=oid,next_origin=max(origin+int(bool(n)),seq[0] if seq else 1),**out)
            result["digest"]=digest(result)
            c.execute("INSERT INTO versions VALUES(?,?,?,?)",(s,f,v,json.dumps(result,sort_keys=True)))
            c.execute("INSERT INTO head VALUES(?,?,?,?,?) ON CONFLICT(s,f) DO UPDATE SET v=excluded.v,i=excluded.i,p=excluded.p",(s,f,v,result["I"],epoch))
            c.execute("INSERT INTO receipts VALUES(?,?,?,?,?)",(oid,cmd,s,f,v))
            self._consume(c,nonce,oid)
            if sn:self._consume(c,sn,oid)
            if sealed:
                self._consume(c,final_nonce,oid);c.execute("UPDATE apm_stage SET state=\'COMMITTED\',result_v=? WHERE id=?",(v,stage_id))
            self._audit(c,s,f,op,actor,epoch,edit)
            if hook:hook("before_commit")
            final_check(source_claims,sn,sealed,final_nonce)
        return dict(status="COMMITTED",manifest=result,metrics=dict(planner_calls=int(planned),elapsed_ns=time.perf_counter_ns()-started))
    def _stage_claims(self,b):
        return dict(purpose="apm-stage/1",stage_id=b["stage_id"],stage_digest=digest(b),actor=b["actor"],session=b["session"],S=b["S"],F=b["F"],operation_id=b["operation_id"])
    def fixture_stage_status(self,id,actor,session,now):
        with self.db() as c:
            c.execute("BEGIN");r=c.execute("SELECT actor,session,state,body,seal,result_v FROM apm_stage WHERE id=?",(id,)).fetchone()
            require(r is not None and tuple(r[:2])==(actor,session),"ACCESS_DENIED","Stage ownership")
            b=open_seal(self._fixture_key,"apm",r[3],r[4]);self._session(c,b["S"],b["F"],actor,session)
            return dict(state="EXPIRED" if r[2]=="SEALED" and now>=b["expires"] else r[2],result_v=r[5],stage_digest=digest(b))
