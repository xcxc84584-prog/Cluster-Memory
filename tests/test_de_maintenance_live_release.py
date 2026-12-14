"""Signed maintenance removes only obsolete acceleration references."""
import os,tempfile,unittest
from unittest.mock import patch
from common import call,Fault
import security_client as auth
class Maintenance(unittest.TestCase):
    def test_live(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot"}):
            call("MainCore","init",dict(roots=[],hosts=[],maintenance_enabled=True,index_management_enabled=True))
            auth.enroll();auth.open_session("1110")
            def d(op,p):return call("D","index."+op,p,session=auth.session())
            def tick():return call("MainCore","maintenance.index.tick",{},session=auth.session())
            d("declare",dict(operation_id="decl",id="tag",name="Topic",description="Test"))
            # W+D is required to retire/revise; default ceiling does not contain D.
            # Inject no policy or DB state: verify bounded live-ref preservation.
            point=dict(S="S",F="F",L=1,W=1,V="a"*64)
            d("put",dict(operation_id="put",id="entry",body=dict(declaration=dict(id="tag",revision=1),data=[dict(id="x",element=dict(kind="coordinate",point=point))])))
            a=tick();self.assertEqual(a["state"],"COMPLETED");self.assertEqual(a["scanned"],1);self.assertEqual(a["removed"],0)
            self.assertEqual(tick()["state"],"NOT_DUE")
            self.assertEqual(len(d("query",dict(declaration=dict(id="tag",revision=1),after="",limit=1))["items"]),1)
            auth.open_session("1000")
            with self.assertRaises(Fault) as e:tick()
            self.assertEqual(e.exception.code,"ACCESS_DENIED")
if __name__=="__main__":unittest.main()
