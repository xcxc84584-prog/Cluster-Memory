"""ABCFG performance profile: explicit allowlist, CAS, atomic history.
Offline fixture only. Local caller must already be authorized by its host.
No RWXD, identity, execution, durability, or validation controls.
"""
import json,sqlite3,time
from pathlib import Path
from contextlib import contextmanager
from common import require,Fault
from linker.abc_wire import exact
MiB=1<<20
# name: default, minimum, maximum (integer or boolean)
SCHEMA={
    **{f"{role}.{k}":v for role in ("A","B","C") for k,v in {
        "workers":(2,1,8),"backlog":(8,0,16),"timeout_ms":(10000,100,30000)}.items()},
    "C.compact":(True,False,True),
    "B.origin_cache_entries":(8,1,64),
    "FG.node_cache":(True,False,True),
    "FG.node_cache_entries":(512,1,2048),
    "FG.node_cache_budget_mib":(2,1,8),
    "G.sqlite_cache_kib":(4096,512,16384),
    "G.lock_wait_ms":(2000,100,5000),
    "PSC.parallel":(4,1,8),
    "PSC.capacity":(32,1,64),
    "PSC.per_key":(8,1,64),
    "PSC.request_budget_mib":(64,1,128),
    "PSC.queue_wait_ms":(10000,100,30000),
    "PSC.plan_cache":(True,False,True),
    "PSC.cache_entries":(256,1,1024),
    "PSC.cache_budget_mib":(2,1,8),
}
def defaults():return {k:v[0] for k,v in SCHEMA.items()}
def validate(values):
    exact(values,tuple(SCHEMA))
    for k,(default,lo,hi) in SCHEMA.items():
        v=values[k]
        require(type(v) is type(default) and lo<=v<=hi,"INVALID_CONFIG","Out of range or wrong type: "+k)
    require(sum(values[r+".workers"] for r in ("A","B","C"))<=24,"RESOURCE_LIMIT","Aggregate workers")
    require(values["PSC.parallel"]<=values["PSC.capacity"] and values["PSC.per_key"]<=values["PSC.capacity"],"INVALID_CONFIG","Lane capacity relation")
    # Accounting estimate, not an RSS guarantee; worker RSS requires separate monitoring.
    estimate=(values["PSC.request_budget_mib"]+values["PSC.cache_budget_mib"])*MiB+values["PSC.parallel"]*(values["G.sqlite_cache_kib"]*1024+values["FG.node_cache_budget_mib"]*MiB)
    require(estimate<=192*MiB,"RESOURCE_LIMIT","Combined configured memory budget")
    return dict(values)
def schema():
    return {k:dict(default=v[0],minimum=v[1],maximum=v[2],type="bool" if type(v[0]) is bool else "int") for k,v in SCHEMA.items()}
class Profiles:
    def __init__(self,state_dir):
        root=Path(state_dir)
        require(root.is_dir(),"INVALID_CONFIG","Existing fixture state directory required")
        self.path=root/"abc-perf-fixture.sqlite3"
        with self.db(True) as c:
            c.execute("CREATE TABLE IF NOT EXISTS profile(id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,body TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS history(generation INTEGER PRIMARY KEY,ts INTEGER NOT NULL,body TEXT NOT NULL)")
            raw=json.dumps(defaults(),sort_keys=True)
            c.execute("INSERT OR IGNORE INTO profile VALUES(1,0,?)",(raw,))
    @contextmanager
    def db(self,write=False):
        c=sqlite3.connect(self.path,timeout=2,isolation_level=None)
        try:
            c.execute("PRAGMA synchronous=FULL")
            if write:c.execute("BEGIN IMMEDIATE")
            yield c
            if write:c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:c.execute("ROLLBACK")
            raise
        finally:c.close()
    def _get(self,c):
        row=c.execute("SELECT generation,body FROM profile WHERE id=1").fetchone()
        return dict(generation=row[0],values=validate(json.loads(row[1])))
    def show(self):
        with self.db() as c:return self._get(c)
    def update(self,expected,changes):
        require(type(expected) is int and expected>=0 and type(changes) is dict and bool(changes),"INVALID_CONFIG","Expected generation and nonempty changes")
        require(set(changes)<=set(SCHEMA),"INVALID_CONFIG","Unknown or protected parameter")
        with self.db(True) as c:
            old=self._get(c);require(old["generation"]==expected,"VERSION_CONFLICT","Performance generation changed")
            new=validate(dict(old["values"],**changes))
            if new==old["values"]:return old
            require(expected<2**53-1,"RESOURCE_LIMIT","Generation limit")
            body=json.dumps(new,sort_keys=True)
            c.execute("UPDATE profile SET generation=?,body=? WHERE id=1",(expected+1,body))
            c.execute("INSERT INTO history VALUES(?,?,?)",(expected+1,int(time.time()),json.dumps(changes,sort_keys=True)))
            return dict(generation=expected+1,values=new)
    def history(self,limit=20):
        require(type(limit) is int and 1<=limit<=100,"INVALID_CONFIG","History limit")
        with self.db() as c:return [dict(generation=g,ts=t,changes=json.loads(b)) for g,t,b in c.execute("SELECT generation,ts,body FROM history ORDER BY generation DESC LIMIT ?",(limit,))]
