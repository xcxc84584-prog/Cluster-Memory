"""Fixture-only scheduler tests. No synthetic evidence in live routes."""
import tempfile,unittest
from pathlib import Path
from plugins.D.validator import Validator as D
from plugins.E.validator import Validator as E
from test_de_stage04 import point,tag,grammar

class Scheduled(unittest.TestCase):
    def test_retry_backoff_restart_and_event_reset(self):
        with tempfile.TemporaryDirectory() as t:
            for cls,name,body in ((D,"D",tag(point(3))),(E,"E",grammar(point(1),point(3)))):
                p=Path(t)/(name+"-fixture.sqlite3");s=cls(p,fixture=True)
                s.declare("s","dec","auth","AUTH","test");s.put("s","put","i",body)
                s.enqueue("s","event","S","F")
                self.assertEqual(s.scheduled_tick("s",lambda _:None,10)[0]["state"],"RETRY")
                self.assertEqual(s.scheduled_tick("s",lambda _:None,14),[])
                s=cls(p,fixture=True)
                self.assertEqual(s.scheduled_tick("s",lambda _:None,15)[0]["state"],"RETRY")
                self.assertEqual(s.scheduled_tick("s",lambda _:None,24),[])
                self.assertEqual(s.pending("s")[0]["attempts"],2)
                self.assertIsNone(s.get("s","i"))
                s.enqueue("s","event2","S","F")
                self.assertEqual(s.scheduled_tick("s",lambda _:None,16)[0]["state"],"RETRY")
                self.assertEqual(s.pending("s")[0]["attempts"],1)
    def test_concurrent_retry_cas(self):
        with tempfile.TemporaryDirectory() as t:
            s=D(Path(t)/"D-fixture.sqlite3",fixture=True)
            s.declare("s","dec","auth","AUTH","test");s.put("s","put","i",tag(point(3)))
            s.enqueue("s","event","S","F")
            def provider(_):
                self.assertEqual(s.scheduled_tick("s",lambda _:None,10)[0]["state"],"RETRY")
                return None
            self.assertEqual(s.scheduled_tick("s",provider,10)[0]["state"],"CONFLICT")
            self.assertEqual(s.pending("s")[0]["attempts"],1)

if __name__=="__main__":unittest.main()
