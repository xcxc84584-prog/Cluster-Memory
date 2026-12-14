"""Separate worker process fixture for FG metadata contract."""
import tempfile,unittest,hashlib
from common import Fault
from linker.managed_fixture import fixture_call
from plugins.G.managed_store import Store
class FGLinkerFixture(unittest.TestCase):
    def test_separate_worker_control(self):
        with tempfile.TemporaryDirectory() as root:
            data=b"ABCD";h=hashlib.sha256(data).hexdigest();Store(root).stage(data,h)
            p=dict(S="S",F="F",V="a"*64,I=0,P=0,valid=True,binding_token="binary/fixture",
                   parentV=None,operation_id="op0",policy_root="b"*64,
                   extents=[dict(origin=1,origin_offset=0,length=4,blob=h,blob_offset=0)])
            m=fixture_call("F","fixture.prepare",{"manifest":p},trace="fg-fixture")["manifest"]
            r=fixture_call("G","commit",{"m":m,"expected":None},root,trace="fg-fixture")
            self.assertEqual(r["result"]["status"],"COMMITTED")
            r=fixture_call("G","status",{"op":"op0"},root,trace="fg-fixture")
            self.assertEqual(r["result"]["manifest"]["V"],m["V"])
            self.assertEqual(Store(root).read("S","F",m["V"],0,4),data)
            with self.assertRaises(Fault):fixture_call("G","stage",{},root)
if __name__=="__main__":unittest.main()
