"""Fixture read adapter: permission and byte reconstruction share one writer-lock epoch.
Trusted callbacks only; no live entry or OS isolation.
"""
import hashlib
from common import require
from linker.managed_wire import extent,MAX_BLOB
from .managed_guarded import Guarded
from .managed_nodes import Port
class ReadGuard(Guarded):
    def guarded_read(self,principal,session,command,locate,evaluate,resolver,hook=None):
        a=command["target"]["start"];s,f=a["S"],a["F"]
        with self.db(True) as c:
            q=self._policy(c,s,f,principal,session)
            require(q["metadata"],"ACCESS_DENIED","Metadata denied")
            m=self._get(c,s,f);require(m is not None,"MAPPING_UNAVAILABLE","Resource unavailable")
            old=self._get(c,s,f,a["V"]);port=Port(c)
            def ext(v):return resolver(port,v,0,v["size"])
            current=ext(m)
            def triples(es):return [[e["origin"],e["origin_offset"],e["length"]] for e in es]
            plan=locate(dict(command=command,anchor=old,current=m,old_extents=triples(ext(old)),current_extents=triples(current)))
            require((plan["S"],plan["F"],plan["V"],plan["I"],plan["P"])==(s,f,m["V"],m["I"],m["P"]),"VERSION_CONFLICT","READ plan snapshot")
            ranges=plan["ranges"];total=0;last=0;es=[]
            for start,end in ranges:
                require(type(start) is int and type(end) is int and last<=start<end<=m["size"],"INVALID_REQUEST","READ range")
                total+=end-start;last=end
                require(total<=MAX_BLOB,"RESOURCE_LIMIT","READ limit")
                es.extend(resolver(port,m,start,end))
            foot=dict(V=m["V"],spans=[dict(origin=e["origin"],start=e["origin_offset"],end=e["origin_offset"]+e["length"]) for e in es],gap=None,required="1000")
            result=evaluate(dict(policy=q["policy"],footprint=foot))
            require(result["decision"]=="ELIGIBLE","APPROVAL_REQUIRED" if result["decision"]=="PENDING" else "ACCESS_DENIED","READ scope denied")
            out=bytearray()
            for e in es:
                e=extent(e)
                row=c.execute("SELECT data FROM blobs WHERE id=?",(e["blob"],)).fetchone()
                require(row is not None and hashlib.sha256(row[0]).hexdigest()==e["blob"],"HASH_MISMATCH","Blob integrity")
                off=e["blob_offset"];end=off+e["length"]
                require(end<=len(row[0]) and len(out)+e["length"]<=total,"OUT_OF_BOUNDS","Blob range")
                out.extend(row[0][off:end])
            require(len(out)==total,"HASH_MISMATCH","Incomplete READ")
            if hook:hook("before_release")
            # Writer lock also serializes fixture policy changes until this read completes.
            return dict(V=m["V"],ranges=ranges,data=bytes(out),sha256=hashlib.sha256(out).hexdigest())
