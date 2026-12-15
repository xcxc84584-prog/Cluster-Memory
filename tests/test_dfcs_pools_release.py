import sqlite3,unittest,zlib
from contextlib import closing
from common import Fault
from plugins.G import dfcs_pool as p

class Pools(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:");self.addCleanup(self.db.close)
        self.db.execute("BEGIN IMMEDIATE");p.schema(self.db)
    def grant(self,sid="s",tecc="t",policy=1,mask="1111"):
        return dict(session_id=sid,tecc=tecc,policy_version=policy,rwxd=mask)
    def scope(self,i,**kw):
        return p.Scope.verified(self.grant(**kw),format(i,"04b"),i)
    def pool(self,i,**kw):return p.Pool(self.db,self.scope(i,**kw))
    def add(self,pool,did,mode="UD",data=None):
        return pool.enqueue(did,mode,"fingerprint","source",10,11,100,data or {"data":did},10**7,100)
    def fault(self,code,fn):
        with self.assertRaises(Fault) as e:fn()
        self.assertEqual(e.exception.code,code)
    def test_all_nonzero_pools_exact_partition(self):
        for i in range(1,16):self.add(self.pool(i),str(i))
        for i in range(1,16):
            q=self.pool(i);rows=q.candidates("UD",12,20)
            self.assertEqual([x[1] for x in rows],[str(i)])
            seq,did,_,_,size,_,_,digest=rows[0]
            self.assertEqual(q.payload(seq,"UD",size,digest),{"data":str(i)})
            for j in range(1,16):
                if j!=i:self.fault("DELIVERY_NOT_FOUND",lambda:self.pool(j).payload(seq,"UD",size,digest))
            q.delivered(seq,12);self.assertFalse(q.ack(did,13));self.assertTrue(q.ack(did,14))
        counts=p.stats(self.db,self.grant())
        self.assertEqual([x["entries"] for x in counts],[0]+[1]*15)
        self.assertFalse(counts[0]["accessible"])
    def test_retained_mode_and_latency_stats_preserve_scope(self):
        q=self.pool(8)
        self.add(q,"one","UD")
        self.add(q,"two","GT")
        self.add(self.pool(8,sid="other"),"foreign","UD")
        seq=q.candidates("UD",12,1)[0][0]
        q.delivered(seq,12)
        q.delivered(seq,13)
        q.ack("one",14)
        x=p.stats(self.db,self.grant())[8]
        self.assertEqual(x["entries"],2)
        self.assertEqual(x["modes"],{"UD":1,"GT":1})
        self.assertEqual(x["states"],{"acked":1,"pending":1})
        self.assertEqual(x["first_delivery_samples"],1)
        self.assertEqual(x["first_delivery_mean_ms"],2000)
        self.assertEqual(x["due_wait_mean_ms"],1000)
        self.assertEqual(x["attempts"],2)
        hidden=p.stats(self.db,self.grant(mask="0100"))[8]
        self.assertEqual(hidden["modes"],{})
        self.assertIsNone(hidden["first_delivery_mean_ms"])
        self.assertEqual(hidden["entries"],0)

    def test_scope_and_attenuation(self):
        self.fault("ACCESS_DENIED",lambda:self.scope(0))
        self.fault("ACCESS_DENIED",lambda:self.scope(4,mask="1000"))
        self.fault("ACCESS_DENIED",lambda:p.Scope.verified(self.grant(),"1111",8))
        self.add(self.pool(8),"one")
        for kw in (dict(sid="other"),dict(tecc="other"),dict(policy=2)):
            q=self.pool(8,**kw)
            self.assertEqual(q.candidates("UD",12,4),[])
            self.fault("DELIVERY_NOT_FOUND",lambda:q.ack("one",12))
        self.fault("DELIVERY_CONFLICT",lambda:self.add(self.pool(4),"one"))
        self.assertTrue(self.add(self.pool(8),"one")["duplicate"])
        self.assertEqual(p.stats(self.db,self.grant(mask="0100"))[8]["entries"],0)
    def test_gt_order_and_no_early_ack(self):
        q=self.pool(8)
        self.add(q,"first","GT");self.add(q,"second","GT")
        self.fault("DELIVERY_NOT_READY",lambda:q.ack("first",11))
        self.assertEqual(q.candidates("GT",12,1)[0][1],"first")
        q.delivered(q.candidates("GT",12,1)[0][0],12)
        self.assertEqual(q.candidates("GT",12,1)[0][1],"first")
        q.ack("first",13)
        self.assertEqual(q.candidates("GT",14,1)[0][1],"second")
    def test_integrity_bounded_inflate_and_reclaim(self):
        q=self.pool(8);self.add(q,"one")
        seq,_,_,_,size,_,_,digest=q.candidates("UD",12,1)[0]
        self.db.execute("UPDATE dfcs_delivery SET data=? WHERE seq=?",(zlib.compress(b"X"*100000),seq))
        self.fault("DELIVERY_CORRUPT",lambda:q.payload(seq,"UD",size,digest))
        self.db.execute("UPDATE dfcs_delivery SET data=? WHERE seq=?",(zlib.compress(b'{"data":"two"}'),seq))
        self.fault("DELIVERY_CORRUPT",lambda:q.payload(seq,"UD",size,digest))
        p.reclaim(self.db,101,3600)
        self.assertEqual(q.candidates("UD",101,1),[])
        self.assertEqual(self.db.execute("SELECT state,data FROM dfcs_delivery").fetchone(),("expired",None))
    def test_legacy_schema_migration(self):
        self.db.execute("DROP TABLE dfcs_delivery")
        self.db.execute("""CREATE TABLE dfcs_delivery(seq INTEGER PRIMARY KEY AUTOINCREMENT,sid TEXT,tecc TEXT,policy INTEGER,rwxd TEXT,did TEXT,mode TEXT,fingerprint TEXT,source TEXT,created REAL,due REAL,expires REAL,state TEXT,data BLOB,raw_size INTEGER,stored_size INTEGER,attempts INTEGER DEFAULT 0,delivered REAL,acked REAL,UNIQUE(sid,did))""")
        raw=b'{"old":true}'
        self.db.execute("INSERT INTO dfcs_delivery(sid,tecc,policy,rwxd,did,mode,fingerprint,source,created,due,expires,state,data,raw_size,stored_size) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",("s","t",1,"1000","old","GT","f","source",10,11,100,"pending",raw,len(raw),len(raw)))
        p.schema(self.db);p.schema(self.db)
        q=self.pool(8);seq,_,_,_,size,_,_,digest=q.candidates("GT",12,1)[0]
        self.assertIsNone(digest);self.assertEqual(q.payload(seq,"GT",size,digest),{"old":True})

if __name__=="__main__":unittest.main()
