"""Cooperative cross-process resource admission, fixture only.
Consecutive READ tickets may overlap. Mutation is an exclusive barrier.
Never expire RUNNING tickets: crash recovery requires trusted operator reconciliation.
"""
import sqlite3,time,secrets
from pathlib import Path
from contextlib import contextmanager
from common import require
from linker.abc_wire import text_id
ACTOR_OUTSTANDING=16
ACTOR_RUNNING=4
ACTOR_BYTES=64<<20
class Gate:
    def __init__(self,root,keep_open=False):
        self.path=Path(root)/"abc-schedule-fixture.sqlite3";self.owner=secrets.token_hex(16)
        self.anchor=sqlite3.connect(self.path,timeout=2,isolation_level=None,check_same_thread=False)
        try:
            self.anchor.execute("PRAGMA journal_mode=WAL")
            self.anchor.execute("PRAGMA synchronous=FULL")
        except BaseException:
            self.anchor.close();raise
        if not keep_open:self.close()
        with self.db() as c:
            c.execute("CREATE TABLE IF NOT EXISTS ticket(id INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT,s TEXT,f TEXT,mode TEXT,state TEXT,deadline REAL,weight INTEGER)")
            c.execute("CREATE INDEX IF NOT EXISTS ticket_key ON ticket(s,f,id)")
            if "principal" not in {r[1] for r in c.execute("PRAGMA table_info(ticket)")}:
                c.execute("ALTER TABLE ticket ADD COLUMN principal TEXT")
            c.execute("CREATE INDEX IF NOT EXISTS ticket_principal ON ticket(principal,state)")
    def close(self):
        if self.anchor is not None:self.anchor.close();self.anchor=None
    @contextmanager
    def db(self):
        c=sqlite3.connect(self.path,timeout=2,isolation_level=None)
        try:
            c.execute("PRAGMA synchronous=FULL");c.execute("BEGIN IMMEDIATE");yield c;c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:c.execute("ROLLBACK")
            raise
        finally:c.close()
    def reserve(self,key,mode,weight,ttl,principal=None):
        principal="owner:"+self.owner if principal is None else "actor:"+text_id(principal)
        require(mode in ("R","W") and type(weight) is int and 0<weight<=128<<20 and 0<ttl<=30,"INVALID_REQUEST","Ticket budget")
        with self.db() as c:
            now=time.time();c.execute("DELETE FROM ticket WHERE state='QUEUED' AND deadline<=?",(now,))
            n,b=c.execute("SELECT count(*),coalesce(sum(weight),0) FROM ticket").fetchone()
            require(n<64 and b+weight<=128<<20,"RESOURCE_LIMIT","Global ticket budget")
            require(c.execute("SELECT count(*) FROM ticket WHERE s=? AND f=?",key).fetchone()[0]<16,"RESOURCE_LIMIT","Global resource budget")
            require(not c.execute("SELECT 1 FROM ticket WHERE principal IS NULL LIMIT 1").fetchone(),"LINKER_UNAVAILABLE","Legacy tickets require reconciliation")
            pn,pb=c.execute("SELECT count(*),coalesce(sum(weight),0) FROM ticket WHERE principal=?",(principal,)).fetchone()
            require(pn<ACTOR_OUTSTANDING and pb+weight<=ACTOR_BYTES,"RESOURCE_LIMIT","Principal ticket budget")
            return c.execute("INSERT INTO ticket(owner,s,f,mode,state,deadline,weight,principal) VALUES(?,?,?,?,'QUEUED',?,?,?)",(self.owner,*key,mode,now+ttl,weight,principal)).lastrowid
    def try_start(self,id):
        with self.db() as c:
            now=time.time();c.execute("DELETE FROM ticket WHERE state='QUEUED' AND deadline<=?",(now,))
            r=c.execute("SELECT s,f,mode,state,principal FROM ticket WHERE id=? AND owner=?",(id,self.owner)).fetchone()
            require(r is not None and r[3]=="QUEUED","LINKER_UNAVAILABLE","Ticket expired or unavailable")
            s,f,mode,_,principal=r
            require(principal is not None,"LINKER_UNAVAILABLE","Legacy ticket")
            if c.execute("SELECT count(*) FROM ticket WHERE principal=? AND state='RUNNING'",(principal,)).fetchone()[0]>=ACTOR_RUNNING:return False
            if c.execute("SELECT count(*) FROM ticket WHERE state='RUNNING'").fetchone()[0]>=8:return False
            # W requires all preceding work and all active same-key reads to finish.
            # R cannot cross an earlier W, nor any active W.
            earlier=c.execute("SELECT 1 FROM ticket WHERE s=? AND f=? AND id<? AND (mode='W' OR ?='W') LIMIT 1",(s,f,id,mode)).fetchone()
            active=c.execute("SELECT 1 FROM ticket WHERE s=? AND f=? AND state='RUNNING' AND (mode='W' OR ?='W') LIMIT 1",(s,f,mode)).fetchone()
            if earlier or active:return False
            c.execute("UPDATE ticket SET state='RUNNING' WHERE id=? AND owner=?",(id,self.owner));return True
    def ready_hint(self,id):
        # Advisory read snapshot only; try_start always rechecks under writer lock.
        c=sqlite3.connect(self.path,timeout=2,isolation_level=None)
        try:
            c.execute("PRAGMA query_only=ON");c.execute("BEGIN")
            r=c.execute("SELECT s,f,mode,principal,deadline,state FROM ticket WHERE id=? AND owner=?",(id,self.owner)).fetchone()
            require(r is not None and r[5]=="QUEUED" and time.time()<r[4],"LINKER_UNAVAILABLE","Ticket expired or unavailable")
            s,f,mode,principal,_,_=r
            require(principal is not None,"LINKER_UNAVAILABLE","Legacy ticket")
            now=time.time()
            if c.execute("SELECT count(*) FROM ticket WHERE state='RUNNING'").fetchone()[0]>=8:return False
            if c.execute("SELECT count(*) FROM ticket WHERE state='RUNNING' AND principal=?",(principal,)).fetchone()[0]>=ACTOR_RUNNING:return False
            earlier=c.execute("SELECT 1 FROM ticket WHERE s=? AND f=? AND id<? AND (state='RUNNING' OR deadline>?) AND (mode='W' OR ?='W') LIMIT 1",(s,f,id,now,mode)).fetchone()
            active=c.execute("SELECT 1 FROM ticket WHERE s=? AND f=? AND state='RUNNING' AND (mode='W' OR ?='W') LIMIT 1",(s,f,mode)).fetchone()
            return not (earlier or active)
        finally:c.close()
    def wait(self,id):
        while not self.try_start(id):
            time.sleep(.01)
            while not self.ready_hint(id):time.sleep(.01)
    def release(self,id,queued_only=False):
        with self.db() as c:
            c.execute("DELETE FROM ticket WHERE id=? AND owner=?"+(" AND state='QUEUED'" if queued_only else ""),(id,self.owner))
    def metrics(self):
        with self.db() as c:
            return dict(queued=c.execute("SELECT count(*) FROM ticket WHERE state='QUEUED'").fetchone()[0],running=c.execute("SELECT count(*) FROM ticket WHERE state='RUNNING'").fetchone()[0])
