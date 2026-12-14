"""Offline durable sealed stage, one bounded payload per seal.
No live route, no MainCore fencing, no partial stream/resume or GC.
Planner and independent verifier are trusted fixture dependencies.
"""
import hashlib,json,time
from common import require
from linker.abc_wire import exact,text_id
from linker.managed_wire import digest,number,MAX_BLOB,MAX_RECORDS
from linker.abc_permit_fixture import issue,verify
from .managed_policy_epoch import EpochGuard
from .managed_nodes import Port
from .managed_stage_kernel import seal as seal_tag,open_seal,blobs as check_blobs,STAGE_LIMIT,ACTIVE_LIMIT,TTL
class DurableStage(EpochGuard):
    def __init__(self,root,key):
        super().__init__(root,key)
        with self.db(True) as c:
            c.execute("CREATE TABLE IF NOT EXISTS durable_stage(id TEXT PRIMARY KEY,op TEXT UNIQUE NOT NULL,principal TEXT NOT NULL,session TEXT NOT NULL,s TEXT NOT NULL,f TEXT NOT NULL,state TEXT NOT NULL,body TEXT NOT NULL,seal TEXT NOT NULL,result_v TEXT)")
            c.execute("CREATE TABLE IF NOT EXISTS durable_origin(s TEXT,f TEXT,next INTEGER NOT NULL,PRIMARY KEY(s,f))")
    def edit(self,command,data,planner,hook=None,guard=None):
        require(command["expected"] is None and guard is None,"UNSUPPORTED_OPERATION","Only fixture seeding or sealed publish")
        return super().edit(command,data,planner,hook,guard)
    def _now(self,clock):
        return int(time.time()) if clock is None else clock()
    def _parent(self,c,principal,session,p,now):
        exact(p,("plan","footprint","permit"));plan=p["plan"];edit=plan["edit"]
        s,f,op=(text_id(edit[k]) for k in ("S","F","operation_id"))
        q=self._policy(c,s,f,principal,session)
        require(q["metadata"],"ACCESS_DENIED","Metadata revoked")
        q=q["policy"]
        claims=dict(principal=principal,session=session,S=s,F=f,operation_id=op,
                    command_digest=plan["command_digest"],plan_digest=digest(plan),
                    footprint_digest=digest(p["footprint"]),edit_digest=digest(edit),policy_digest=digest(q),epoch=q["epoch"])
        nonce=verify(self._fixture_key,p["permit"],claims,now)
        require(c.execute("SELECT 1 FROM fixture_nonce WHERE nonce=?",(nonce,)).fetchone() is None,"REPLAY","Parent permit consumed")
        require(c.execute("SELECT 1 FROM receipts WHERE op=?",(op,)).fetchone() is None,"REPLAY","Operation committed")
        old=self._get(c,s,f);expected=edit["expected"]
        require(old is not None and expected is not None and expected=={k:old[k] for k in ("V","I","P")},"VERSION_CONFLICT","Stage base CAS")
        return edit,old,nonce,q
    def _row(self,c,id,principal,session):
        for x in (id,principal,session):text_id(x)
        r=c.execute("SELECT state,body,seal,result_v,s,f,principal,session,op FROM durable_stage WHERE id=?",(id,)).fetchone()
        require(r is not None and (r[6],r[7])==(principal,session),"ACCESS_DENIED","Stage ownership")
        body=open_seal(self._fixture_key,"durable",r[1],r[2])
        require(body["stage_id"]==id and body["principal"]==principal and body["session"]==session and
                (body["S"],body["F"],body["operation_id"])==(r[4],r[5],r[8]) ,"HASH_MISMATCH","Stage descriptor")
        return r,body
    def _claims(self,b):
        return dict(purpose="durable-stage/1",stage_id=b["stage_id"],stage_digest=digest(b),principal=b["principal"],session=b["session"],S=b["S"],F=b["F"],operation_id=b["operation_id"])
    def _blobs(self,c,rows):return check_blobs(c,rows)
    def seal(self,id,principal,session,prepared,data,planner,verifier,clock=None,hook=None):
        for x in (id,principal,session):text_id(x)
        with self.db(True) as c:
            now=self._now(clock);edit,old,_,q=self._parent(c,principal,session,prepared,now)
            s,f,op=(edit[k] for k in ("S","F","operation_id"))
            p,d,n=(number(edit[k]) for k in ("p","d","bytes"))
            require(type(data) is bytes and len(data)==n<=MAX_BLOB,"RESOURCE_LIMIT","Fixture payload")
            require(edit["blob"]==(hashlib.sha256(data).hexdigest() if data else None),"HASH_MISMATCH","Payload hash")
            require(p<=old["size"] and d<=old["size"]-p and bool(d or n),"OUT_OF_BOUNDS","Stage geometry")
            prior=c.execute("SELECT id FROM durable_stage WHERE id=? OR op=?",(id,op)).fetchall()
            if prior:
                require(prior==[(id,)],"OPERATION_CONFLICT","Stage ID or operation reused")
                r,b=self._row(c,id,principal,session)
                require(b["prepared_digest"]==digest(prepared) and b["edit"]==edit,"OPERATION_CONFLICT","Stage command differs")
                require(r[0]=="SEALED" and now<b["expires"],"STAGE_UNAVAILABLE","Stage terminal or expired")
                return b
            require(c.execute("SELECT count(*) FROM durable_stage").fetchone()[0]<STAGE_LIMIT,"RESOURCE_LIMIT","Stage records")
            require(c.execute("SELECT count(*) FROM durable_stage WHERE state='SEALED'").fetchone()[0]<ACTIVE_LIMIT,"RESOURCE_LIMIT","Active stage budget")
            origin=None
            if n:
                seq=c.execute("SELECT next FROM durable_origin WHERE s=? AND f=?",(s,f)).fetchone()
                origin=max(old["next_origin"],seq[0] if seq else 1)
                require(origin<2**53-1,"RESOURCE_LIMIT","Origin reservation")
                c.execute("INSERT INTO durable_origin VALUES(?,?,?) ON CONFLICT(s,f) DO UPDATE SET next=excluded.next",(s,f,origin+1))
            self._stage(c,data,edit["blob"]);port=Port(c)
            candidate=planner(port,old,dict(edit),origin if n else old["next_origin"])
            self._blobs(c,verifier(port,old,edit,origin,candidate))
            b=dict(kind="durable-stage/1",stage_id=id,principal=principal,session=session,S=s,F=f,operation_id=op,
                   edit=edit,prepared_digest=digest(prepared),parent_permit_digest=digest(prepared["permit"]),
                   policy_digest=digest(q),origin=origin,candidate=candidate,created=now,expires=now+TTL)
            c.execute("INSERT INTO durable_stage VALUES(?,?,?,?,?,?,?,?,?,NULL)",(id,op,principal,session,s,f,"SEALED",json.dumps(b,sort_keys=True),seal_tag(self._fixture_key,"durable",b)))
            if hook:hook("before_seal")
        if hook:hook("after_seal")
        return b
    def authorize(self,id,principal,session,prepared,clock=None):
        with self.db(True) as c:
            now=self._now(clock);r,b=self._row(c,id,principal,session)
            require(r[0]=="SEALED" and now<b["expires"],"STAGE_UNAVAILABLE","Stage terminal or expired")
            self._parent(c,principal,session,prepared,now)
            require(b["prepared_digest"]==digest(prepared),"INVALID_PERMIT","Stage permit mismatch")
            return issue(self._fixture_key,self._claims(b),now)
    def publish(self,id,principal,session,prepared,token,verifier,clock=None,hook=None):
        with self.db(True) as c:
            now=self._now(clock);r,b=self._row(c,id,principal,session)
            require(r[0]=="SEALED" and now<b["expires"],"STAGE_UNAVAILABLE","Stage terminal or expired")
            edit,old,nonce,_=self._parent(c,principal,session,prepared,now)
            require(b["prepared_digest"]==digest(prepared) and b["edit"]==edit,"INVALID_PERMIT","Stage permit mismatch")
            final_nonce=verify(self._fixture_key,token,self._claims(b),now)
            require(final_nonce!=nonce and c.execute("SELECT 1 FROM fixture_nonce WHERE nonce=?",(final_nonce,)).fetchone() is None,"REPLAY","Final permit consumed")
            out=b["candidate"];self._blobs(c,verifier(Port(c),old,edit,b["origin"],out))
            require(c.execute("SELECT count(*) FROM versions").fetchone()[0]<MAX_RECORDS,"RESOURCE_LIMIT","Version quota")
            s,f,op=(edit[k] for k in ("S","F","operation_id"));cmd=digest(edit)
            seq=c.execute("SELECT next FROM durable_origin WHERE s=? AND f=?",(s,f)).fetchone()
            m=dict(S=s,F=f,V=digest([s,f,cmd]),I=old["I"]+1,P=old["P"],parentV=old["V"],operation_id=op,
                   next_origin=max(old["next_origin"],seq[0] if seq else 1),**out)
            m["digest"]=digest(m)
            c.execute("INSERT INTO versions VALUES(?,?,?,?)",(s,f,m["V"],json.dumps(m,sort_keys=True)))
            c.execute("UPDATE head SET v=?,i=?,p=? WHERE s=? AND f=?",(m["V"],m["I"],m["P"],s,f))
            c.execute("INSERT INTO receipts VALUES(?,?,?,?,?)",(op,cmd,s,f,m["V"]))
            if hook:hook("before_commit")
            now=self._now(clock)
            require(now<b["expires"],"STAGE_UNAVAILABLE","Stage expired")
            # Revalidate time without checking the newly inserted receipt.
            q=self._policy(c,s,f,principal,session)
            require(q["metadata"] and digest(q["policy"])==b["policy_digest"],"ACCESS_DENIED","Policy changed")
            from linker.abc_permit_fixture import verify as vfy
            claims=dict(principal=principal,session=session,S=s,F=f,operation_id=op,
                        command_digest=prepared["plan"]["command_digest"],plan_digest=digest(prepared["plan"]),
                        footprint_digest=digest(prepared["footprint"]),edit_digest=cmd,policy_digest=b["policy_digest"],epoch=q["policy"]["epoch"])
            require(vfy(self._fixture_key,prepared["permit"],claims,now)==nonce,"INVALID_PERMIT","Parent permit")
            require(vfy(self._fixture_key,token,self._claims(b),now)==final_nonce,"INVALID_PERMIT","Final permit")
            c.execute("INSERT INTO fixture_nonce VALUES(?,?)",(nonce,op));c.execute("INSERT INTO fixture_nonce VALUES(?,?)",(final_nonce,op))
            c.execute("UPDATE durable_stage SET state='COMMITTED',result_v=? WHERE id=?",(m["V"],id))
        if hook:hook("after_commit")
        return dict(status="COMMITTED",manifest=m)
    def stage_status(self,id,principal,session,clock=None):
        with self.db() as c:
            c.execute("BEGIN");r,b=self._row(c,id,principal,session)
            require(self._policy(c,b["S"],b["F"],principal,session)["metadata"],"ACCESS_DENIED","Metadata revoked")
            state="EXPIRED" if r[0]=="SEALED" and self._now(clock)>=b["expires"] else r[0]
            return dict(state=state,stage_digest=digest(b),result_v=r[3])
    def abort(self,id,principal,session,clock=None):
        with self.db(True) as c:
            r,b=self._row(c,id,principal,session)
            require(self._policy(c,b["S"],b["F"],principal,session)["metadata"],"ACCESS_DENIED","Metadata revoked")
            require(r[0]=="SEALED","STAGE_UNAVAILABLE","Stage terminal")
            state="EXPIRED" if self._now(clock)>=b["expires"] else "ABORTED"
            c.execute("UPDATE durable_stage SET state=? WHERE id=?",(state,id))
            return state
