import json,os,sqlite3,tempfile,unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from common import Fault,request
from maincore.__main__ import dispatch,db
from security_wire import mac
from maincore import trlog_store

class TrLog(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env=patch.dict(os.environ,{"CM_HOME":self.tmp.name})
        self.env.start(); self.addCleanup(self.env.stop)
        self.send("init",{})
    def send(self,op,p):
        return dispatch(request("MainCore",op,p))
    def events(self):
        return [dict(timestamp="2026-12-14T00:00:00+00:00",type="PERFORMANCE",plugin="A",duration_ms=5),
                dict(timestamp="2026-12-14T00:00:10+00:00",type="ERROR",plugin="B"),
                dict(timestamp="2026-12-14T00:00:20+00:00",type="PERFORMANCE",plugin="A",duration_ms=15)]
    def test_compact_lossless_and_pagination(self):
        events=self.events(); self.send("log.append",{"events":events})
        r=self.send("log.list",{"limit":1,"plugin":"A"})
        self.assertEqual(r["events"],[events[2]])
        self.assertTrue(r["has_more"])
        self.assertEqual(self.send("log.list",{"before":r["next_before"],"plugin":"A"})["events"],[events[0]])
        with closing(db()) as c, c:
            body=c.execute("SELECT body FROM logs ORDER BY id LIMIT 1").fetchone()[0]
            self.assertEqual(json.loads(body),events[0]); self.assertLess(len(body),len(json.dumps(events[0])))
    def test_stats(self):
        self.send("log.append",{"events":self.events()})
        a=self.send("log.stats",{})["series"][0]
        self.assertEqual((a["count"],a["errors"],a["duration_mean_ms"],a["duration_max_ms"]),(3,1,10,15))
        self.assertTrue(a["anomalous"])
    def test_invalid(self):
        for p in ({"limit":0},{"before":-1},{"plugin":[]},{"bad":1}):
            with self.assertRaises(Fault): self.send("log.list",p)
        with self.assertRaises(Fault): self.send("log.stats",{"bucket_seconds":0})
        with self.assertRaises(Fault): self.send("log.append",{"events":[{},{}]})
    def signed(self,rwxd="1100",key="page_size",value=7):
        from maincore.security import schema
        import time
        sid="1"*32; eid="2"*64; secret="3"*64
        with closing(db()) as c, c:
            schema(c)
            principal=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])["principal"]
            c.execute("INSERT INTO environments VALUES(?,?,?,?,0)",(eid,"4"*64,"5"*32,principal))
            c.execute("INSERT INTO sessions VALUES(?,?,?,?,?,1,0)",(sid,eid,secret,rwxd,time.time()+600))
        r=request("MainCore","log.config.set",{"key":key,"value":value})
        r["auth"]={"session_id":sid,"tag":mac(secret,{"session_id":sid,"request":r})}
        return r
    def test_signed_config_replay_and_policy_unchanged(self):
        r=self.signed(); self.assertEqual(dispatch(r)["value"],7)
        self.assertEqual(self.send("log.config.get",{})["page_size"],7)
        self.assertEqual(self.send("status",{})["policy_version"],1)
        with self.assertRaises(Fault) as e: dispatch(r)
        self.assertEqual(e.exception.code,"REPLAY_DENIED")
    def test_read_only_cannot_tune(self):
        with self.assertRaises(Fault) as e: dispatch(self.signed(rwxd="1000"))
        self.assertEqual(e.exception.code,"ACCESS_DENIED")
    def test_security_config_forbidden(self):
        with self.assertRaises(Fault) as e: dispatch(self.signed(key="max_rwxd"))
        self.assertEqual(e.exception.code,"CONFIG_NOT_ALLOWED")
    def test_unsigned_config_denied(self):
        with self.assertRaises(Fault): self.send("log.config.set",{"key":"page_size","value":9})

if __name__=="__main__": unittest.main()
