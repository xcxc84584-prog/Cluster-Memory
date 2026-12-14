"""APM snapshot READ: private reconstruction, short final authorization transaction.
Trusted offline fixture. Linearization is final commit, not transport delivery.
"""
import hashlib,time
from common import require
from linker.abc_wire import exact
from linker.managed_wire import digest,MAX_BLOB
from linker.abc_multi_wire import ranges
from linker.abc_permit_fixture import verify
from .managed_cached_port import CachedPort
from .managed_nodes import Port
class SnapshotRead:
    def snapshot_read(self,actor,session,raw,token,clock,normalize,locate,compact_plan,tree_factory,policy,cache_nodes=True,hook=None):
        started=time.perf_counter_ns();command=normalize(raw);t=command["target"]
        require(command["operation"]=="READ" and t["kind"]=="coordinate_range","UNSUPPORTED_TARGET","Snapshot READ only")
        s,f=t["start"]["S"],t["start"]["F"];oid=command["operation_id"]
        claims=dict(purpose="apm-request/1",actor=actor,session=session,request_digest=digest(raw))
        # No bytes escape this method until the final transaction commits.
        with self.db() as c:
            c.execute("PRAGMA query_only=ON");c.execute("BEGIN")
            sess=self._session(c,s,f,actor,session);cap=sess[0]
            nonce=verify(self._fixture_key,token,claims,clock());self._nonce(c,nonce)
            require(not c.execute("SELECT 1 FROM apm_stage WHERE op=?",(oid,)).fetchone(),"OPERATION_CONFLICT","Operation reserved by stage")
            m=self._get(c,s,f);require(m is not None,"MAPPING_UNAVAILABLE","Resource missing")
            a=self._get(c,s,f,t["start"]["V"])
            port=CachedPort(c,getattr(self,"_node_cache_entries",512),getattr(self,"_node_cache_budget",2<<20),readonly=True) if cache_nodes else Port(c,readonly=True)
            tree=tree_factory(port)
            compact=compact_plan is not None and (command["location_code"] in ("00","01") or a["V"]==m["V"])
            if compact:
                require(tree.stats(m["root"])[0]==m["size"],"HASH_MISMATCH","Current root summary")
                q=compact_plan(dict(command=command,anchor=a,current=m))
            else:
                def triples(v):return [[e["origin"],e["origin_offset"],e["length"]] for e in tree.spans(v["root"],0,v["size"])]
                current=triples(m);q=locate(dict(command=command,anchor=a,current=m,old_extents=current if a["V"]==m["V"] else triples(a),current_extents=current))
            exact(q,("S","F","V","I","P","ranges","command_digest","location_code"))
            require(all(q[k]==m[k] for k in ("S","F","V","I","P")) and q["command_digest"]==digest(command) and q["location_code"]==command["location_code"],"HASH_MISMATCH","READ plan binding")
            rr=ranges(q["ranges"],m["size"]);total=sum(y-x for x,y in rr)
            require(total<=min(MAX_BLOB,getattr(self,"_snapshot_read_limit",MAX_BLOB)),"RESOURCE_LIMIT","READ budget")
            rows=[]
            for x,y in rr:rows.extend(tree.spans(m["root"],x,y))
            self._check(c,s,f,rows,"1000",cap,actor,policy)
            origins=None
            if getattr(self,"_snapshot_origin_evidence",False):
                require(len(rows)<=4096,"RESOURCE_LIMIT","Origin evidence span budget")
                origins=[dict(origin=e["origin"],start=e["origin_offset"],end=e["origin_offset"]+e["length"]) for e in rows]
            if hook:hook("snapshot_authorized")
            out=bytearray();last=None;blob=None;fetches=0;verified=set()
            for e in rows:
                if last!=e["blob"]:
                    b=c.execute("SELECT data FROM blobs WHERE id=?",(e["blob"],)).fetchone()
                    require(b is not None,"HASH_MISMATCH","Blob missing")
                    if e["blob"] not in verified:
                        require(hashlib.sha256(b[0]).hexdigest()==e["blob"],"HASH_MISMATCH","Blob")
                        verified.add(e["blob"])
                    last=e["blob"];blob=b[0];fetches+=1
                x=e["blob_offset"];z=x+e["length"];require(z<=len(blob),"HASH_MISMATCH","Blob range");out.extend(blob[x:z])
            require(len(out)==total,"HASH_MISMATCH","READ size")
            snap=m["digest"];epoch=m["P"];v=m["V"]
            c.execute("COMMIT")
        if hook:hook("before_finalize")
        waiting=time.perf_counter_ns()
        with self.db(True) as c:
            locked=time.perf_counter_ns()
            # Every legitimate policy mutation advances P under this same writer lock.
            # Compare complete current manifest digest and session, not just V.
            require(self._session(c,s,f,actor,session)==sess,"ACCESS_DENIED","Session changed")
            cur=self._get(c,s,f)
            require(cur is not None and cur["digest"]==snap,"VERSION_CONFLICT","Snapshot version or policy changed")
            require(verify(self._fixture_key,token,claims,clock())==nonce,"INVALID_PERMIT","Credential changed")
            self._nonce(c,nonce)
            require(not c.execute("SELECT 1 FROM apm_stage WHERE op=?",(oid,)).fetchone(),"OPERATION_CONFLICT","Operation reserved by stage")
            self._consume(c,nonce,oid);self._audit(c,s,f,"READ",actor,epoch,q)
            if hook:hook("finalize_locked")
            require(verify(self._fixture_key,token,claims,clock())==nonce,"INVALID_PERMIT","Credential changed")
        end=time.perf_counter_ns()
        result=dict(status="READ",data=bytes(out),V=v,ranges=q["ranges"],metrics=dict(snapshot=True,compact=compact,blob_fetches=fetches,blob_hash_verifications=len(verified),extent_count=len(rows),elapsed_ns=end-started,final_lock_wait_ns=locked-waiting,final_transaction_ns=end-locked))

        if origins is not None:result["origin_spans"]=origins
        return result
