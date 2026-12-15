"""MC-TRLOG-BROWSE: whole-store query, bounded page, fixed upper watermark.
Uses MainCore's initialized local-principal gate; never creates another log store.
"""
import datetime as dt
import json
import re
from common import require
from .trlog_store import REPLY_BYTES

MAX_ID=2**63-1
MIN_TIME=-62135596800000
MAX_TIME=253402300799999
FIELDS={"through","cursor","limit","keyword","level","method","status","agent","component","operation","start","end","day","order","ids","stats","head","facets","select_ids"}

def decimal(v,low=0,high=MAX_ID):
    require(type(v) is str and 1<=len(v)<=20 and re.fullmatch(r"-?(0|[1-9][0-9]*)",v) and str(int(v))==v and low<=int(v)<=high,
            "INVALID_ARGUMENT","Invalid numeric cursor or bound")
    return int(v)

def CP(p):
    require(type(p) is dict and set(p)<=FIELDS,"INVALID_ARGUMENT","Unknown log browse field")
    limit=p.get("limit",25)
    require(type(limit) is int and 1<=limit<=200,"INVALID_ARGUMENT","Invalid log page size")
    require(p.get("order","desc") in ("asc","desc"),"INVALID_ARGUMENT","Invalid log ordering")
    for k in ("keyword","level","method","status","agent","component","operation"):
        if k in p: require(type(p[k]) is str and len(p[k])<=(4096 if k=="keyword" else 256),"INVALID_ARGUMENT","Invalid log filter")
    for k in ("stats","head","facets","select_ids"):
        require(p.get(k,"0") in ("0","1"),"INVALID_ARGUMENT","Invalid browse flag")
    if p.get("head")=="1":
        require(set(p)=={"head"},"INVALID_ARGUMENT","Head request accepts no filters")
    if p.get("facets")=="1":
        require(set(p)=={"facets","through"},"INVALID_ARGUMENT","Facets require an exact snapshot")
    if p.get("select_ids")=="1":
        require("through" in p and not (set(p)&{"cursor","ids","head","facets"}),"INVALID_ARGUMENT","Selection requires a frozen query without cursor or IDs")
    through=decimal(p["through"]) if "through" in p else None
    cursor=None
    if "cursor" in p:
        require(type(p["cursor"]) is str and len(p["cursor"])<=42 and p["cursor"].count(":")==1 and through is not None,"INVALID_ARGUMENT","Invalid browse cursor")
        t,i=p["cursor"].split(":");cursor=(decimal(t,MIN_TIME-1,MAX_TIME),decimal(i,1))
        require(cursor[1]<=through,"INVALID_ARGUMENT","Cursor outside snapshot")
    start=decimal(p["start"],MIN_TIME,MAX_TIME) if "start" in p else None
    end=decimal(p["end"],MIN_TIME,MAX_TIME) if "end" in p else None
    require(start is None or end is None or start<=end,"INVALID_ARGUMENT","Invalid log time range")
    day=decimal(p["day"],MIN_TIME,MAX_TIME-86400000) if "day" in p else None
    if day is not None: require((day+28800000)%86400000==0,"INVALID_ARGUMENT","Invalid UTC+08 day boundary")
    ids=None
    if "ids" in p:
        require(type(p["ids"]) is str and len(p["ids"])<=4000,"INVALID_ARGUMENT","Invalid selected IDs")
        raw=p["ids"].split(",");require(1<=len(raw)<=100,"RESOURCE_LIMIT","At most 100 selected IDs per request")
        ids=[decimal(x,1) for x in raw];require(len(set(ids))==len(ids),"INVALID_ARGUMENT","Duplicate selected ID")
    status=p.get("status","all")
    require(status in ("all","non-http","1xx","2xx","3xx","4xx","5xx") or re.fullmatch(r"[1-5][0-9]{2}",status),"INVALID_ARGUMENT","Invalid HTTP status")
    return limit,through,cursor,start,end,day,ids

def text(x): return x if type(x) is str else ""
def epoch(body):
    try:
        e=json.loads(body);s=e.get("timestamp")
        if type(s) is not str:return MIN_TIME-1
        d=dt.datetime.fromisoformat(s.replace("Z","+00:00"))
        if d.tzinfo is None:return MIN_TIME-1
        delta=d.astimezone(dt.timezone.utc)-dt.datetime(1970,1,1,tzinfo=dt.timezone.utc)
        return delta.days*86400000+delta.seconds*1000+delta.microseconds//1000
    except (ValueError,TypeError,OverflowError,AttributeError):return MIN_TIME-1

def project(body,field):
    e=json.loads(body)
    if field=="level":return text(e.get("level")) or (e.get("type") if e.get("type") in ("ERROR","WARN","DEBUG","INFO") else "WARN" if e.get("type")=="VU_WARNING" else "UNKNOWN")
    if field=="method":return text(e.get("http_method")).upper() or "non-http"
    if field=="status":
        s=e.get("http_status");return str(s) if type(s) is int and 100<=s<=599 else "non-http"
    if field=="component":return text(e.get("component")) or text(e.get("plugin"))
    if field=="operation":return text(e.get("operation_id")) or text(e.get("trace_id"))
    if field=="agent":return text(e.get("agent_id"))
    return ""

def AE(c,p):
    limit,through,cursor,start,end,day,ids=CP(p)
    if not c.in_transaction:c.execute("BEGIN")
    high=c.execute("SELECT COALESCE(MAX(id),0) FROM logs").fetchone()[0]
    if p.get("head")=="1":return {"schema":"trlog-head/1","through":str(high)}
    through=high if through is None else through
    require(through<=high,"LOG_CURSOR_RESET","Log store changed; refresh query")
    c.create_function("cm_log_ms",1,epoch,deterministic=True)
    c.create_function("cm_log_field",2,project,deterministic=True)
    c.create_function("cm_log_lower",1,lambda body:json.dumps(json.loads(body),ensure_ascii=False,separators=(",",":")).lower(),deterministic=True)
    if p.get("facets")=="1":
        # Bounded global options, not options fabricated from the visible page.
        options={};truncated={}
        for field in ("level","method","status","agent","component"):
            rows=c.execute("""SELECT DISTINCT cm_log_field(body,?) AS value FROM logs
                WHERE id<=? AND length(cm_log_field(body,?)) BETWEEN 1 AND 256
                ORDER BY value LIMIT 257""",(field,through,field)).fetchall()
            options[field]=[r[0] for r in rows[:256]]
            truncated[field]=len(rows)>256
        return {"schema":"trlog-facets/1","through":str(through),"options":options,"truncated":truncated}
    where=["id<=?"];args=[through]
    operation=p.get("operation","")
    if operation:where.append("cm_log_field(body,'operation')=?");args.append(operation)
    else:
        if p.get("keyword"):where.append("instr(cm_log_lower(body),?)>0");args.append(p["keyword"].lower())
        for f in ("level","method","status","agent","component"):
            v=p.get(f,"all")
            if v=="all":continue
            if f=="status" and v.endswith("xx"):where.append("substr(cm_log_field(body,'status'),1,1)=?");args.append(v[0])
            else:where.append("cm_log_field(body,?)=?");args.extend((f,v))
    if ids is not None:where.append("id IN ("+",".join("?" for _ in ids)+")");args.extend(ids)
    base_where=" AND ".join(where);base_args=tuple(args)
    if start is not None:where.append("cm_log_ms(body)>=?");args.append(start)
    if end is not None:where.append("cm_log_ms(body)<=?");args.append(end)
    filtered=" AND ".join(where);filtered_args=tuple(args)
    if p.get("select_ids")=="1":
        # Selection transfers IDs only. Fail the entire request at the cap.
        selected=c.execute("SELECT id FROM logs WHERE "+filtered+" ORDER BY id LIMIT 10001",filtered_args).fetchall()
        require(len(selected)<=10000,"RESOURCE_LIMIT","Full result selection exceeds 10000 IDs; narrow the search")
        return {"schema":"trlog-selection/1","through":str(through),"ids":[str(row[0]) for row in selected]}
    stats=None
    if p.get("stats","1")=="1":
        total,warn,error,invalid=c.execute("SELECT COUNT(*),COALESCE(SUM(cm_log_field(body,'level')='WARN'),0),COALESCE(SUM(cm_log_field(body,'level')='ERROR'),0),COALESCE(SUM(cm_log_ms(body)=?),0) FROM logs WHERE "+filtered,(MIN_TIME-1,*filtered_args)).fetchone()
        stats={"total":total,"warn":warn,"error":error,"invalid_time":invalid,"bins":[{"normal":0,"warn":0,"error":0} for _ in range(24)]}
        if day is not None:
            sql="SELECT (cm_log_ms(body)-?)/3600000,CASE cm_log_field(body,'level') WHEN 'ERROR' THEN 'ERROR' WHEN 'WARN' THEN 'WARN' ELSE 'NORMAL' END,COUNT(*) FROM logs WHERE "+base_where+" AND cm_log_ms(body)>=? AND cm_log_ms(body)<? GROUP BY 1,2"
            for hour,level,n in c.execute(sql,(day,*base_args,day,day+86400000)):
                stats["bins"][hour]["error" if level=="ERROR" else "warn" if level=="WARN" else "normal"]+=n
    order=p.get("order","desc");direction="DESC" if order=="desc" else "ASC";op="<" if order=="desc" else ">"
    if cursor is not None:
        where.append("(cm_log_ms(body),id)"+op+"(?,?)");args.extend(cursor)
    sql="SELECT id,body,cm_log_ms(body) AS stamp FROM logs WHERE "+" AND ".join(where)+" ORDER BY stamp "+direction+",id "+direction+" LIMIT ?"
    records=[];used=0;next_cursor=None;more=False
    for rid,body,stamp in c.execute(sql,(*args,limit+1)):
        n=len(body.encode("utf-8"))+128
        if len(records)>=limit or used+n>REPLY_BYTES:
            require(bool(records),"LOG_EVENT_TOO_LARGE","Single log exceeds page budget");more=True;break
        records.append({"storage_id":str(rid),"event":json.loads(body),"time_valid":stamp!=MIN_TIME-1})
        used+=n;next_cursor=str(stamp)+":"+str(rid)
    return {"schema":"trlog-browse/1","through":str(through),"records":records,"next_cursor":next_cursor if more else None,"stats":stats}
