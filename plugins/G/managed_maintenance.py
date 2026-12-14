"""Trusted local maintenance for the known managed fixture schema.
Mark every historical version and stage except explicitly retired APM stages.
No automatic deletion, no agent/CLI route, no deletion of policy or replay evidence.
"""
import hashlib,json
from common import require
from linker.abc_wire import revision
from linker.managed_wire import digest,extent,MAX_RECORDS
from .managed_nodes import Port,MAX_OBJECTS
from .managed_stage_kernel import open_seal
def collect(store,apply=False,expire_before=None):
    require(type(apply) is bool,"INVALID_REQUEST","Explicit maintenance mode")
    require(expire_before is None or (type(expire_before) is int and 0<=expire_before<2**53),"INVALID_REQUEST","Trusted maintenance cutoff")
    with store.db(True) as c:
        tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        require({"nodes","blobs","versions","head","receipts","apm_stage"}<=tables,"INVALID_CONFIG","Unknown managed schema")
        # Only known root-owning tables are supported; unknown extensions may own roots.
        allowed={"nodes","blobs","versions","head","receipts","fixture_policy","fixture_nonce",
                 "apm_session","apm_resource","apm_origin","apm_gap","apm_stage","apm_reservation","apm_audit",
                 "durable_stage","durable_origin","sqlite_sequence",
                 # Owner public-key state and approval receipts contain no GC roots.
                 # They are retained unchanged; all unknown tables still fail closed.
                 "apm_owner_authority","apm_owner_receipt"}
        require(tables<=allowed,"INVALID_CONFIG","Unknown table; collection refused")
        port=Port(c,readonly=True);seen=set();pending=[];blob_sizes={}
        def push(k):
            if k is None:return
            revision(k)
            if k not in seen:
                require(len(seen)<MAX_OBJECTS,"RESOURCE_LIMIT","GC mark budget")
                seen.add(k);pending.append(k)
        def roots(m):
            require(type(m) is dict and "root" in m and "index" in m,"HASH_MISMATCH","Root descriptor")
            push(m["root"]);revision(m["index"]);push(m["index"])
        require(c.execute("SELECT count(*) FROM versions").fetchone()[0]<=MAX_RECORDS,"RESOURCE_LIMIT","Version mark budget")
        for s,f,v,raw in c.execute("SELECT s,f,v,body FROM versions"):
            m=json.loads(raw)
            require((m["S"],m["F"],m["V"])==(s,f,v) and digest({k:x for k,x in m.items() if k!="digest"})==m["digest"],"HASH_MISMATCH","Version integrity")
            roots(m)
        require(not c.execute("SELECT 1 FROM head h LEFT JOIN versions v ON v.s=h.s AND v.f=h.f AND v.v=h.v WHERE v.v IS NULL LIMIT 1").fetchone(),"HASH_MISMATCH","Missing head version")
        require(not c.execute("SELECT 1 FROM receipts r LEFT JOIN versions v ON v.s=r.s AND v.f=r.f AND v.v=r.v WHERE v.v IS NULL LIMIT 1").fetchone(),"HASH_MISMATCH","Missing receipt version")
        stages=0;retired=0;newly_retired=0
        for table,domain in (("apm_stage","apm"),("durable_stage","durable")):
            if table not in tables:continue
            if domain=="apm":
                for id,op,actor,sid,state,raw,tag,result_v in c.execute("SELECT id,op,actor,session,state,body,seal,result_v FROM apm_stage").fetchall():
                    b=open_seal(store._fixture_key,domain,raw,tag)
                    require((b["stage_id"],b["operation_id"],b["actor"],b["session"])==(id,op,actor,sid),"HASH_MISMATCH","APM stage identity")
                    require(state in ("SEALED","COMMITTED","EXPIRED"),"HASH_MISMATCH","Unknown APM stage state")
                    # Keep authenticated descriptor and operation reservation.
                    # Never make a retired stage ID reusable.
                    if state=="EXPIRED" or (state=="SEALED" and expire_before is not None and b["expires"]<=expire_before):
                        require(result_v is None,"HASH_MISMATCH","Retired stage has result")
                        if state=="SEALED":
                            newly_retired+=1
                            if apply:c.execute("UPDATE apm_stage SET state='EXPIRED' WHERE id=? AND state='SEALED'",(id,))
                        retired+=1
                    else:roots(b["candidate"]);stages+=1
            else:
                for id,op,s,f,principal,sid,raw,tag in c.execute("SELECT id,op,s,f,principal,session,body,seal FROM durable_stage"):
                    b=open_seal(store._fixture_key,domain,raw,tag)
                    require((b["stage_id"],b["operation_id"],b["S"],b["F"],b["principal"],b["session"])==(id,op,s,f,principal,sid),"HASH_MISMATCH","Durable stage identity")
                    roots(b["candidate"]);stages+=1
        while pending:
            k=pending.pop();n=port.get(k);kind=n.get("kind")
            if kind=="leaf":
                e=extent(n["extent"]);h=e["blob"]
                if h not in blob_sizes:
                    row=c.execute("SELECT data FROM blobs WHERE id=?",(h,)).fetchone()
                    require(row is not None and hashlib.sha256(row[0]).hexdigest()==h,"HASH_MISMATCH","Reachable blob")
                    blob_sizes[h]=len(row[0])
                require(e["blob_offset"]+e["length"]<=blob_sizes[h],"HASH_MISMATCH","Reachable blob bounds")
            elif kind=="branch":
                revision(n["left"]);revision(n["right"]);push(n["left"]);push(n["right"])
            elif kind=="origin-index/1":
                push(n["root"])
                for row in n["rows"]:revision(row[3]);push(row[3])
            elif kind=="origin-index/2":
                push(n["root"]);push(n["parents"]);push(n["origins"])
            elif kind=="origin-map/1":
                push(n["left"]);push(n["right"]);v=n["value"]
                require(type(v) is list and len(v) in (2,4),"HASH_MISMATCH","Unknown map value")
                ref=v[0] if len(v)==2 else v[3];revision(ref);push(ref)
            else:require(False,"INVALID_CONFIG","Unknown reachable node kind")
        c.execute("CREATE TEMP TABLE gc_nodes(id TEXT PRIMARY KEY)")
        c.execute("CREATE TEMP TABLE gc_blobs(id TEXT PRIMARY KEY)")
        c.executemany("INSERT INTO gc_nodes VALUES(?)",((k,) for k in seen))
        c.executemany("INSERT INTO gc_blobs VALUES(?)",((k,) for k in blob_sizes))
        def measure(table,mark,column):
            where=" WHERE NOT EXISTS(SELECT 1 FROM "+mark+" m WHERE m.id="+table+".id)"
            n,b=c.execute("SELECT count(*),coalesce(sum(length("+column+")),0) FROM "+table+where).fetchone()
            if apply:c.execute("DELETE FROM "+table+where)
            return n,b
        n,nb=measure("nodes","gc_nodes","body");b,bb=measure("blobs","gc_blobs","data")
        return dict(applied=apply,retained_nodes=len(seen),retained_blobs=len(blob_sizes),retained_stages=stages,retired_stages=retired,newly_retired_stages=newly_retired,orphan_nodes=n,orphan_blobs=b,reclaimable_payload_bytes=nb+bb)
