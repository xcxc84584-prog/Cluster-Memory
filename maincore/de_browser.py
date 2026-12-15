"""Projection inside the signed D/E transaction. No client-supplied paths or coordinates."""
import datetime as dt
import hashlib
import json
from common import require, Fault
from security_wire import canonical
from linker.de_index_wire import refs

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")

def schema(c):
    c.execute("""CREATE TABLE IF NOT EXISTS de_times(
        plugin TEXT,actor TEXT,did TEXT,created TEXT,updated TEXT,
        PRIMARY KEY(plugin,actor,did))""")
    c.execute("""CREATE TABLE IF NOT EXISTS de_success(
        plugin TEXT,actor TEXT,did TEXT,sid TEXT,rid TEXT,at TEXT,
        PRIMARY KEY(plugin,actor,did,sid,rid))""")
    c.execute("CREATE INDEX IF NOT EXISTS de_success_time ON de_success(plugin,actor,did,at)")

def changed(c,k,op,p):
    stamp=now()
    if op=="declare":
        c.execute("INSERT INTO de_times VALUES(?,?,?,?,?)",(*k,p["id"],stamp,stamp))
    elif op in ("revise","retire"):
        c.execute("UPDATE de_times SET updated=? WHERE plugin=? AND actor=? AND did=?",(stamp,*k,p["id"]))

def record(c,k,page,sid,rid):
    # A successful request counts once per declaration, even with multiple ranges.
    ids={did for item in page["items"] for did,_ in refs(k[0],item["body"])}
    stamp=now()
    c.executemany("INSERT OR IGNORE INTO de_success VALUES(?,?,?,?,?,?)",
                  [(*k,did,sid,rid,stamp) for did in ids])

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def date(value):
    if not value:return None
    try:
        t=dt.datetime.fromisoformat(value.replace("Z","+00:00"))
        require(t.tzinfo is not None,"INVALID_REQUEST","UTC offset required")
        return t.astimezone(dt.timezone.utc).isoformat(timespec="microseconds")
    except (ValueError,OverflowError):
        raise Fault("INVALID_REQUEST","Invalid date")

def state(c,k,version):
    rows=c.execute("""SELECT h.id,h.rev,d.name,d.description,t.created,t.updated
      FROM de_head h JOIN de_decl d USING(plugin,actor,id,rev)
      LEFT JOIN de_times t ON t.plugin=h.plugin AND t.actor=h.actor AND t.did=h.id
      WHERE h.plugin=? AND h.actor=? AND d.state='ACTIVE' ORDER BY h.id""",k).fetchall()
    gens=c.execute("SELECT id,gen,deleted FROM de_instance WHERE plugin=? AND actor=? ORDER BY id",k).fetchall()
    stats=c.execute("SELECT did,count(*),max(at) FROM de_success WHERE plugin=? AND actor=? GROUP BY did ORDER BY did",k).fetchall()
    return digest([k,version,rows,gens,stats]),rows,{i:(n,t) for i,n,t in stats}

def sources(c,k,did,rev):
    from .de_index import all_active
    rows=c.execute("""SELECT i.id,i.gen,i.body FROM de_ref r JOIN de_instance i
      ON i.plugin=r.plugin AND i.actor=r.actor AND i.id=r.iid
      WHERE r.plugin=? AND r.actor=? AND r.did=? AND r.rev=? AND i.deleted=0 ORDER BY i.id""",(*k,did,rev))
    for iid,gen,raw in rows:
        body=json.loads(raw)
        if not all_active(c,k,k[0],body):continue
        allowed=None if k[0]=="D" else {x["target"] for x in body["describe"] if x["declaration"]["id"]==did}
        for item in body["data"]:
            if allowed is None or item["id"] in allowed:
                yield digest([iid,gen,item["id"]]),iid,gen,item

def read(c,k,version,p):
    stamp,rows,stats=state(c,k,version)
    kind="tag" if k[0]=="D" else "grammar"
    token=p.get("snapshot_id","")
    if token:
        require(token.split(".")[0]==stamp,"GENERATION_CONFLICT","List changed")
    if p["view"]!="page":
        for did,rev,name,description,created,updated in rows:
            if did!=p["id"] or str(rev)!=p["version"]:continue
            items=[]
            offset=int(p.get("source_cursor","0"))
            scanned=0
            more=False
            for code,iid,gen,item in sources(c,k,did,rev):
                if p["view"]=="preview":
                    if code==p["source_id"] and str(gen)==p["source_version"]:
                        return dict(items=[dict(id=iid,generation=gen,body={"data":[item]})],next_after=None)
                else:
                    scanned+=1
                    if scanned<=offset:continue
                    if len(items)==100:
                        more=True
                        break
                    # Only an opaque handle is published before FG authorization.
                    items.append(dict(source_id=code,status="pending",version=gen))
            if p["view"]=="detail":
                require(offset<=scanned,"INVALID_REQUEST","Source cursor exceeds result")
                return dict(kind=kind,id=did,version=rev,snapshot_id=token,definition=description,
                            notes=None,updated_at=updated,last_retrieved_at=stats.get(did,(0,None))[1],sources=items,
                            next_source_cursor=str(offset+len(items)) if more else None)
        raise Fault("GENERATION_CONFLICT","Declaration or source changed")
    args={key:value for key,value in p.items() if key not in ("cursor","snapshot_id")}
    snapshot=stamp+"."+digest(args)
    require(not token or token==snapshot,"GENERATION_CONFLICT","Query changed")
    start,end=date(p.get("start")),date(p.get("end"))
    require(not(start and end) or start<end,"INVALID_REQUEST","Invalid interval")
    ranged=bool(start or end)
    historical=ranged and p["time_type"]=="retrieved"
    counts={}
    if historical:
        counts=dict(c.execute("""SELECT did,count(*) FROM de_success WHERE plugin=? AND actor=?
            AND at>=? AND at<? GROUP BY did""",(*k,start or "",end or "Z")))
    matches=[]
    for did,rev,name,description,created,updated in rows:
        if p.get("agent_id") and p["agent_id"]!=k[1]:continue
        if not any(p.get("keyword","").casefold() in x.casefold() for x in (did,name,description)):continue
        if ranged and created is None:raise Fault("RETRIEVAL_HISTORY_UNAVAILABLE","Legacy history unavailable")
        if historical and not counts.get(did):continue
        if ranged and not historical:
            t=created if p["time_type"]=="created" else updated
            if (start and t<start) or (end and t>=end):continue
        n=stats.get(did,(0,None))[0] if created else None
        matches.append(dict(type=kind,id=did,version=rev,name=name,agent_id=k[1],created_at=created,
                            retrieval_count=n,range_retrieval_count=counts.get(did),source_count=0))
    field="created_at" if p["sort"].startswith("created") else "range_retrieval_count" if historical else "retrieval_count"
    matches.sort(key=lambda x:x[field] or ("" if field=="created_at" else 0),reverse=p["sort"].endswith("desc"))
    matches.sort(key=lambda x:x[field] is None)
    offset=int(p.get("cursor","0"))
    require(offset<=len(matches),"INVALID_REQUEST","Invalid cursor")
    page=matches[offset:offset+25]
    for x in page:x["source_count"]=sum(1 for _ in sources(c,k,x["id"],x["version"]))
    values=[x["range_retrieval_count" if historical else "retrieval_count"] for x in matches]
    return dict(schema="ui-list-page/1",kind=kind,snapshot_id=snapshot,total=len(rows),matched=len(matches),
                total_retrieval_count=None if None in values else str(sum(values)),items=page,
                retrieval_coverage="complete" if None not in values else "unavailable",
                next_cursor=str(offset+25) if offset+25<len(matches) else None)
