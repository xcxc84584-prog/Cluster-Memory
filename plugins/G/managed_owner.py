"""Private managed-store owner operations; called only by the authority bridge.
No public G route, no fixture enrollment or takeover calls.
"""
from common import require
from security_wire import canonical
from plugins.B.tasks.B_T006 import transition
def inventory(store,p):
    with store.db() as c:
        c.execute("BEGIN")
        m=store._get(c,p["S"],p["F"]);require(m is not None,"MAPPING_UNAVAILABLE","Managed resource missing")
        rows=c.execute("SELECT o FROM apm_origin WHERE s=? AND f=? AND o>? ORDER BY o LIMIT ?",(p["S"],p["F"],p["after"],p["limit"]+1)).fetchall()
        records=[store._record(c,p["S"],p["F"],x[0]) for x in rows[:p["limit"]]]
        # Bound response, including potentially fragmented policy rows.
        require(len(canonical(records))<=750000,"RESOURCE_LIMIT","Use a smaller origin inventory page")
        return dict(manifest=m,origins=records,next_after=rows[p["limit"]-1][0] if len(rows)>p["limit"] else None)
def mutate(store,p,trace):
    s,f=p["S"],p["F"]
    with store.db(True) as c:
        m=store._get(c,s,f)
        require(m is not None and (m["V"],m["P"])==(p["V"],p["P"]),"VERSION_CONFLICT","Managed resource version or policy generation changed")
        if p["action"]=="adopt":
            b=store._record(c,s,f,p["origin"])
            b["rows"]=transition(b["rows"],b["length"],p["start"],p["end"],p["permission"],"user",b["creator"],True)
            store._write(c,s,f,b)
            c.execute("UPDATE apm_resource SET taken=1 WHERE s=? AND f=?",(s,f))
        else:
            require(p["position"]<=m["size"],"OUT_OF_BOUNDS","Gap outside current resource")
            c.execute("INSERT INTO apm_gap VALUES(?,?,?,?,?) ON CONFLICT(s,f,v,pos) DO UPDATE SET permission=excluded.permission",(s,f,m["V"],p["position"],p["permission"]))
        epoch=store._epoch(c,s,f)
        store._audit(c,s,f,"OWNER_"+p["action"].upper(),"user",epoch,dict(trace_id=trace,request={k:v for k,v in p.items() if k!="signature"}))
        return dict(status="COMMITTED",V=m["V"],P=epoch)
