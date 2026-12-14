"""Private version ledger: one transaction per complete snapshot, no arbitrary CLI mutation."""
import json,hashlib,re,sqlite3
from contextlib import contextmanager
from common import require,Fault,state_dir
from security_wire import canonical

MAX_COMMANDS=512
def valid_path(s,empty=False):
    require(type(s) is str and len(s)<=160 and ((empty and s=="") or re.fullmatch(r"[a-z][a-z0-9-]*( [a-z][a-z0-9-]*){0,5}",s)),
        "CLI_INVALID_COMMAND_PATH","Use a space-separated command path, without cm or option values")
    return s
def limit(n):
    require(type(n) is int and 1<=n<=100,"INVALID_ARGUMENT","limit must be 1..100")
    return n
@contextmanager
def db():
    root=state_dir()/"clihelp";root.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(root/"catalog.sqlite3",timeout=10)
    try:
        with c:
            c.execute("CREATE TABLE IF NOT EXISTS command_head(path TEXT PRIMARY KEY,rev INTEGER NOT NULL,state TEXT NOT NULL,digest TEXT NOT NULL,body TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS command_history(seq INTEGER PRIMARY KEY AUTOINCREMENT,path TEXT NOT NULL,rev INTEGER NOT NULL,event TEXT NOT NULL,digest TEXT NOT NULL,body TEXT NOT NULL,UNIQUE(path,rev))")
            c.execute("CREATE INDEX IF NOT EXISTS command_revision ON command_history(path,rev)")
            yield c
    finally:c.close()
def sync(c,snapshot):
    require(type(snapshot) is dict and snapshot.get("schema")=="cli-catalog/1","CATALOG_INVALID","Unsupported catalog schema")
    commands=snapshot.get("commands")
    require(type(commands) is list and 0<len(commands)<=MAX_COMMANDS,"CATALOG_INVALID","Invalid command count")
    current={}
    for x in commands:
        require(type(x) is dict and type(x.get("arguments")) is list and type(x.get("owner")) is str,"CATALOG_INVALID","Invalid command record")
        path=valid_path(x.get("command"))
        require(path not in current,"CATALOG_INVALID","Duplicate command")
        body=canonical(x).decode("ascii");current[path]=(hashlib.sha256(body.encode("ascii")).hexdigest(),body)
    require("help" in current and "init" in current,"CATALOG_INVALID","Incomplete parser catalog")
    c.execute("BEGIN IMMEDIATE")
    heads={r[0]:r[1:] for r in c.execute("SELECT path,rev,state,digest,body FROM command_head")}
    def record(path,rev,event,state,digest,body):
        c.execute("INSERT INTO command_history(path,rev,event,digest,body) VALUES(?,?,?,?,?)",(path,rev,event,digest,body))
        c.execute("INSERT INTO command_head VALUES(?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET rev=excluded.rev,state=excluded.state,digest=excluded.digest,body=excluded.body",(path,rev,state,digest,body))
    for path,(digest,body) in sorted(current.items()):
        old=heads.get(path)
        if old is None:record(path,1,"ADDED","ACTIVE",digest,body)
        elif old[1]=="REMOVED":record(path,old[0]+1,"RESTORED","ACTIVE",digest,body)
        elif old[2]!=digest:record(path,old[0]+1,"CHANGED","ACTIVE",digest,body)
    for path,old in sorted(heads.items()):
        if path not in current and old[1]=="ACTIVE":record(path,old[0]+1,"REMOVED","REMOVED",old[2],old[3])
    return c.execute("SELECT COALESCE(MAX(seq),0) FROM command_history").fetchone()[0]
def describe(c,path):
    valid_path(path)
    r=c.execute("SELECT rev,state,digest,body FROM command_head WHERE path=?",(path,)).fetchone()
    if r is None:raise Fault("COMMAND_NOT_FOUND","Unknown command; use cm help list --prefix PREFIX")
    if r[1]=="REMOVED":raise Fault("COMMAND_REMOVED","Command removed at revision %d; run cm help history %s"%(r[0],path))
    return dict(json.loads(r[3]),revision=r[0],state=r[1],fingerprint=r[2])
def listing(c,p):
    prefix=valid_path(p.get("prefix",""),True);after=valid_path(p.get("after",""),True);n=limit(p.get("limit",50))
    rows=c.execute("SELECT path,rev,body FROM command_head WHERE state='ACTIVE' AND path>? AND substr(path,1,?)=? ORDER BY path LIMIT ?",(after,len(prefix),prefix,n+1)).fetchall()
    return {"commands":[dict(command=x[0],revision=x[1],owner=json.loads(x[2])["owner"],availability=json.loads(x[2])["availability"]) for x in rows[:n]],
        "next_after":rows[n-1][0] if len(rows)>n else None}
def history(c,p):
    path=valid_path(p["command"]);after=p.get("after",0);n=limit(p.get("limit",50))
    require(type(after) is int and 0<=after<2**63,"INVALID_ARGUMENT","Invalid revision cursor")
    require(c.execute("SELECT 1 FROM command_head WHERE path=?",(path,)).fetchone(),"COMMAND_NOT_FOUND","No observed command history")
    rows=c.execute("SELECT rev,event,digest,body FROM command_history WHERE path=? AND rev>? ORDER BY rev LIMIT ?",(path,after,n+1)).fetchall()
    return {"command":path,"history":[dict(revision=r[0],event=r[1],fingerprint=r[2],descriptor=json.loads(r[3])) for r in rows[:n]],
        "next_after":rows[n-1][0] if len(rows)>n else None}
def changes(c,p):
    since=p.get("since",0);n=limit(p.get("limit",50))
    require(type(since) is int and 0<=since<2**63,"INVALID_ARGUMENT","Invalid catalog cursor")
    rows=c.execute("SELECT seq,path,rev,event FROM command_history WHERE seq>? ORDER BY seq LIMIT ?",(since,n+1)).fetchall()
    return {"changes":[dict(seq=r[0],command=r[1],revision=r[2],event=r[3]) for r in rows[:n]],
        "next_since":rows[min(n,len(rows))-1][0] if rows else since,"has_more":len(rows)>n}
