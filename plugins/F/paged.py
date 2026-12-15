"""Versioned, resumable 256 MiB index segments; bounded SQLite page and blob reads."""
import hashlib,json,sqlite3,struct,bisect,time
from contextlib import contextmanager
from dataclasses import asdict
from common import state_dir,require,Fault
from security_wire import canonical
from f_limits import SOURCE_MAX,INDEX_SEGMENT,INDEX_WINDOW,INDEX_DISK_MAX,INDEX_CACHE_KIB,GF_INDEX_SLOTS,GF_INDEX_CACHE_PER_SLOT_KIB
from .registry import check,FError,uint,COORD_TEXT
from .scan import Scanner,GridScanner,STEP,locate
from .engine import Coordinate
from . import persistent
from .range_stream import verify
from .admission import index_slot
RECORD=struct.Struct("<QQQQ")
SCHEMA=2
LEGACY_SCHEMA=1

@contextmanager
def db():
    c=sqlite3.connect(state_dir()/"f_paged_index.db",timeout=10)
    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA cache_size=-%d"%GF_INDEX_CACHE_PER_SLOT_KIB)
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA journal_mode=DELETE")
        page=c.execute("PRAGMA page_size").fetchone()[0]
        c.execute("PRAGMA max_page_count=%d"%(INDEX_DISK_MAX//page))
        check(c.execute("PRAGMA page_count").fetchone()[0]*page<=INDEX_DISK_MAX,
              "RESOURCE_LIMIT","F3.INDEX","Index DB exceeds disk budget")
        c.execute("""CREATE TABLE IF NOT EXISTS jobs(
           id TEXT PRIMARY KEY,identity TEXT NOT NULL,size INTEGER NOT NULL,
           done INTEGER NOT NULL,state TEXT NOT NULL,complete INTEGER NOT NULL,
           points INTEGER NOT NULL,bytes INTEGER NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS segments(
           id TEXT NOT NULL,start INTEGER NOT NULL,end INTEGER NOT NULL,
           first_p INTEGER,first_l INTEGER,first_w INTEGER,
           blob BLOB NOT NULL,digest TEXT NOT NULL,source_hash TEXT NOT NULL,
           PRIMARY KEY(id,start),FOREIGN KEY(id) REFERENCES jobs(id))""")
        c.execute("CREATE INDEX IF NOT EXISTS by_byte ON segments(id,first_p)")
        c.execute("CREATE INDEX IF NOT EXISTS by_coord ON segments(id,first_l,first_w)")
        c.commit()
        yield c
    except sqlite3.Error as e:
        c.rollback()
        raise FError("RESOURCE_LIMIT" if getattr(e,"sqlite_errorcode",0)==sqlite3.SQLITE_FULL else "INDEX_STORAGE_ERROR",
                     "F3.INDEX","Persistent index transaction failed") from e
    finally: c.close()

def binding(g,p,schema=SCHEMA):
    f,token=persistent.resolve(g["format_ref"],p.get("coordinate_version",COORD_TEXT))
    check(f.kind in ("utf8","utf16le","utf16be"),"FUNCTION_INVALID","F3.INDEX","Paged index requires bound text function")
    if "binding_token" in p:
        check(p["binding_token"]==token,"VERSION_MISMATCH","F1.SELECT","Binding changed")
    info={"schema":schema,"storage_id":g["storage_id"],"resource_id":g["resource_id"],
          "format_ref":g["format_ref"],"revision":g["revision"],"size":g["size"],
          "function":asdict(f),"binding_token":token}
    return f,token,hashlib.sha256(canonical(info)).hexdigest(),canonical(info).decode("ascii")

def row(c,key,identity):
    r=c.execute("SELECT identity,size,done,state,complete,points,bytes FROM jobs WHERE id=?",(key,)).fetchone()
    if r is not None: check(r[0]==identity,"INDEX_CORRUPT","F3.INDEX","Index identity mismatch")
    return r

def summary(g,token,key,r):
    return dict(index_id=key,storage_id=g["storage_id"],resource_id=g["resource_id"],revision=g["revision"],
                binding_token=token,size=g["size"],committed_bytes=r[2] if r else 0,
                complete=bool(r and r[4]),points=r[5] if r else 0,index_payload_bytes=r[6] if r else 0,
                next_offset=r[2] if r else 0,segment_bytes=INDEX_SEGMENT,cache_budget_bytes=GF_INDEX_CACHE_PER_SLOT_KIB*1024,
                configured_total_cache_bytes=INDEX_CACHE_KIB*1024,index_admission_slots=GF_INDEX_SLOTS,
                index_schema=json.loads(r[0])["schema"] if r else SCHEMA)

def checkpoint_pair(blob,reverse,a,b):
    # Binary search packed records directly, without building per-query arrays.
    n=len(blob)//RECORD.size
    def at(i):return RECORD.unpack_from(blob,i*RECORD.size)
    def key(i):
        point=at(i)
        return point[1:3] if reverse else point[0]
    pos=bisect.bisect_right(range(n),(a,b) if reverse else a,key=key)-1
    check(pos>=0,"INDEX_CORRUPT","F3.INDEX","Missing preceding checkpoint")
    return at(pos),at(pos+1)[0] if pos+1<n else None

def operation(r,sid,g,checkpoint):
    p=r["payload"];op=r["operation"]
    check(g["size"]<=SOURCE_MAX,"RESOURCE_LIMIT","F3.INDEX","Source exceeds 1 TiB")
    f,token,key,identity=binding(g,p)
    def current():
        checkpoint()
        check(persistent.resolve(g["format_ref"],f.coordinate_version)[1]==token,
              "VERSION_MISMATCH","F1.SELECT","Binding changed during index operation")
    with index_slot(),db() as c:
        schema=SCHEMA
        old=row(c,key,identity)
        if old is None:
            _,_,legacy_key,legacy_identity=binding(g,p,LEGACY_SCHEMA)
            legacy=row(c,legacy_key,legacy_identity)
            if legacy is not None:
                key,identity,old,schema=legacy_key,legacy_identity,legacy,LEGACY_SCHEMA
        if op=="index.status":
            current()
            return summary(g,token,key,old)
        if op=="index.locate":
            check(old and old[4],"INDEX_INCOMPLETE","F3.INDEX","Complete current-revision index required")
            reverse=p["direction"]=="reverse"
            if reverse:
                q=p.get("coordinate")
                check(isinstance(q,dict) and set(q)=={"S","F","L","W","V"},"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Five coordinate fields required")
                check((q["S"],q["F"])==(g["storage_id"],g["resource_id"]),"OUTPUT_SCHEMA_INVALID","F4.VALIDATE","Resource mismatch")
                check(q["V"]==g["revision"],"REVISION_CHANGED","F4.VALIDATE","Source revision changed")
                check(f.reverse,"REVERSE_UNSUPPORTED","F3.INDEX","Function disallows reverse")
                check(p.get("binding_token")==token,"VERSION_MISMATCH","F1.SELECT","Reverse requires binding token")
                a=uint(q["L"],"F4.VALIDATE","COORDINATE_OUT_OF_RANGE"); b=uint(q["W"],"F4.VALIDATE","COORDINATE_OUT_OF_RANGE")
                check(0<a<=SOURCE_MAX+1 and 0<b<=SOURCE_MAX+1,"COORDINATE_OUT_OF_RANGE","F4.VALIDATE","Coordinate outside range")
                got=c.execute("SELECT blob,digest FROM segments WHERE id=? AND (first_l,first_w)<=(?,?) ORDER BY first_l DESC,first_w DESC,start DESC LIMIT 1",(key,a,b)).fetchone()
            else:
                a=uint(p.get("address"),"F4.VALIDATE","ADDRESS_OUT_OF_RANGE");b=0
                check(a<g["size"],"ADDRESS_OUT_OF_RANGE","F4.VALIDATE","Address outside source")
                got=c.execute("SELECT blob,digest FROM segments WHERE id=? AND first_p<=? ORDER BY first_p DESC LIMIT 1",(key,a)).fetchone()
            check(got is not None,"COORDINATE_OUT_OF_RANGE" if reverse else "INDEX_CORRUPT","F3.INDEX","No checkpoint")
            blob,digest=got
            check(0<len(blob)<=INDEX_SEGMENT//STEP*32+64 and len(blob)%32==0 and hashlib.sha256(blob).hexdigest()==digest,
                  "INDEX_CORRUPT","F3.INDEX","Index segment integrity mismatch")
            point,next_p=checkpoint_pair(blob,reverse,a,b)
            off=point[0]
            if next_p is None:next_p=c.execute("SELECT min(first_p) FROM segments WHERE id=? AND first_p>?",(key,off)).fetchone()[0]
            end=g["size"] if next_p is None else next_p
            length=end-off
            check(0<length<=INDEX_WINDOW and end<=g["size"],"INDEX_CORRUPT","F3.INDEX","Checkpoint range outside budget")
            if not reverse: check(off<=a<off+length,"INDEX_CORRUPT","F3.INDEX","Index gap exceeds scan budget")
            data=bytearray()
            proof=verify(r,sid,g,current,offset=off,length=length,on_data=data.extend)
            x,y=locate(f.kind,point,bytes(data),reverse,a,b)
            current()
            result={"address":x} if reverse else {"coordinate":asdict(Coordinate(g["storage_id"],g["resource_id"],x,y,g["revision"]))}
            return dict(result,index_id=key,binding_token=token,revision=g["revision"],function_id=f.id,
                        coordinate_version=f.coordinate_version,scanned_range_bytes=proof["bytes"],checkpoint_offset=off)
        check(op=="index.build","INVALID_REQUEST","F3.INDEX","Unknown index operation")
        off,n=p["offset"],p["length"]
        done=old[2] if old else 0
        check(not old or not old[4],"INDEX_COMPLETE","F3.INDEX","Index already complete")
        check(off==done and n==min(INDEX_SEGMENT,g["size"]-done),"INDEX_OFFSET_MISMATCH","F3.INDEX","Use status next_offset and exact segment length")
        scan=(Scanner if schema==LEGACY_SCHEMA else GridScanner)(f.kind,json.loads(old[3]) if old else None)
        check(scan.received==done,"INDEX_CORRUPT","F3.INDEX","Continuation mismatch")
        chunks=bytearray()
        def consume(data):
            chunks.extend(scan.feed(data))
            check(len(chunks)<=INDEX_SEGMENT//STEP*32+64,"RESOURCE_LIMIT","F3.INDEX","Index segment exceeds budget")
        t=time.perf_counter()
        try:
            proof=verify(r,sid,g,current,on_data=consume)
            final=off+n==g["size"]
            if final: chunks.extend(scan.feed(b"",True))
        finally:
            if isinstance(scan,GridScanner): scan.close()
        check(scan.received==off+n and len(chunks)%32==0 and len(chunks)<=INDEX_SEGMENT//STEP*32+64,
              "INDEX_CORRUPT","F3.INDEX","Scanner result mismatch")
        count=len(chunks)//32
        first=RECORD.unpack_from(chunks) if count else (None,None,None,None)
        c.execute("BEGIN IMMEDIATE")
        latest=row(c,key,identity)
        check(latest==old,"INDEX_CONFLICT","F3.INDEX","Another writer committed; reload status")
        current()
        if old is None:
            c.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?)",(key,identity,g["size"],0,"{}",0,0,0))
        c.execute("INSERT INTO segments VALUES(?,?,?,?,?,?,?,?,?)",(key,off,off+n,*first[:3],bytes(chunks),hashlib.sha256(chunks).hexdigest(),proof["sha256"]))
        c.execute("UPDATE jobs SET done=?,state=?,complete=?,points=points+?,bytes=bytes+? WHERE id=?",
                  (off+n,json.dumps(scan.save(),separators=(",",":")),int(final),count,len(chunks),key))
        c.commit()
        elapsed=time.perf_counter()-t
        return dict(summary(g,token,key,row(c,key,identity)),segment_verified_bytes=n,
                    segment_sha256=proof["sha256"],build_seconds=elapsed,build_bytes_per_second=n/max(elapsed,1e-9),
                    scan_workers_requested=getattr(scan,"workers",1),scan_workers_peak=getattr(scan,"max_workers_used",1),
                    native_scan_ns=getattr(scan,"native_scan_ns",None),
                    scan_pool_calls=getattr(scan,"pool_calls",0),scan_borrowed_blocks=getattr(scan,"borrowed_blocks",0),
                    scan_copied_input_bytes=getattr(scan,"copied_input_bytes",None),
                    producer_engine=proof.get("producer_engine"),producer_pipeline_profile=proof.get("producer_pipeline_profile",{}),
                    consumer_profile=proof.get("consumer_profile",{}))
