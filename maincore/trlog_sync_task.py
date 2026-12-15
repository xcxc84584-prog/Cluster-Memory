"""Read-only forward cursor, using MainCore's existing local-principal gate."""
import json
from common import require
from .trlog_store import REPLY_BYTES

def CP(p):
    require(type(p) is dict and set(p) <= {"after","through","limit"}, "INVALID_ARGUMENT","Invalid log sync fields")
    def cursor(v):
        require(type(v) is str and 1<=len(v)<=19 and v.isascii() and v.isdigit() and str(int(v))==v and int(v)<=2**63-1,
                "INVALID_ARGUMENT","Invalid log cursor")
        return int(v)
    a=cursor(p.get("after","0"))
    t=None if p.get("through") is None else cursor(p["through"])
    limit=p.get("limit",200)
    require(type(limit) is int and 1<=limit<=200 and (t is None or a<=t),"INVALID_ARGUMENT","Invalid sync bounds")
    return a,t,limit

def AE(c,p):
    after,through,limit=CP(p)
    if not c.in_transaction: c.execute("BEGIN")
    high=c.execute("SELECT COALESCE(MAX(id),0) FROM logs").fetchone()[0]
    require(after<=high and (through is None or through<=high),"LOG_CURSOR_RESET","Log store changed; restart sync")
    through=high if through is None else through
    result=[]; used=0; cursor=after; more=False
    for rid,body in c.execute("SELECT id,body FROM logs WHERE id>? AND id<=? ORDER BY id LIMIT ?",(after,through,limit+1)):
        n=len(body.encode("utf-8"))+128
        if len(result)>=limit or used+n>REPLY_BYTES:
            require(bool(result),"LOG_EVENT_TOO_LARGE","Single log exceeds sync page budget")
            more=True; break
        result.append({"storage_id":str(rid),"event":json.loads(body)})
        used+=n;cursor=rid
    return {"schema":"trlog-sync/1","records":result,"through":str(through),"next_after":str(cursor if more else through),"has_more":more}
