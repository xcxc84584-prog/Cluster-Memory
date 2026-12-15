import datetime as dt
import unittest
import tempfile
import os
from unittest.mock import patch
from common import Fault, request
from maincore.__main__ import dispatch

class BrowseTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        env=patch.dict(os.environ,{"CM_HOME":t.name});env.start();self.addCleanup(env.stop)
        self.send("init",{})
    def send(self,op,p):return dispatch(request("MainCore",op,p))
    def append(self,events):
        for i in range(0,len(events),256):self.send("log.append",{"events":events[i:i+256]})
    def event(self,i,**kw):
        return dict(timestamp="2026-12-14T21:00:00+08:00",type="INFO",message="event "+str(i),agent_id="agent",**kw)
    def test_full_history_over_old_limit(self):
        self.append([self.event(i,component="A") for i in range(10025)])
        self.append([self.event("needle",component="B",level="ERROR",http_status=403)])
        p=self.send("log.browse",{"limit":25})
        self.assertEqual(p["stats"]["total"],10026);self.assertEqual(len(p["records"]),25);self.assertIsNotNone(p["next_cursor"])
        q=self.send("log.browse",{"limit":25,"through":p["through"],"cursor":p["next_cursor"]})
        self.assertFalse({r["storage_id"] for r in p["records"]}&{r["storage_id"] for r in q["records"]})
        x=self.send("log.browse",{"keyword":"EVENT 0","component":"A"});self.assertEqual(x["stats"]["total"],1)
        x=self.send("log.browse",{"level":"ERROR","status":"4xx","component":"B"});self.assertEqual(x["stats"]["total"],1)
        self.append([self.event("new")]);x=self.send("log.browse",{"through":p["through"],"limit":1});self.assertEqual(x["stats"]["total"],10026)
        self.assertEqual(self.send("log.browse",{"head":"1"})["through"],"10027")
    def test_time_and_selection(self):
        self.append([self.event(1,trace_id="trace"),{"timestamp":"invalid","type":"VU_WARNING","message":"legacy"}])
        day=str(int(dt.datetime(2026,12,14,tzinfo=dt.timezone(dt.timedelta(hours=8))).timestamp()*1000))
        p=self.send("log.browse",{"day":day});self.assertEqual(p["stats"]["bins"][21]["normal"],1);self.assertEqual(p["stats"]["invalid_time"],1)
        self.assertEqual(self.send("log.browse",{"operation":"trace"})["stats"]["total"],1)
        self.assertEqual(self.send("log.browse",{"ids":"2"})["records"][0]["storage_id"],"2")
        for q in ({"cursor":"0:1"},{"ids":"1,1"},{"limit":201},{"head":"1","keyword":"x"}):
            with self.assertRaises(Fault):self.send("log.browse",q)
if __name__=="__main__":unittest.main()
