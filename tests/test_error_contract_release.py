import unittest
from common import Fault,reply,request
from linker.error_contract import envelope,from_response,describe
from plugins.CLIHelp.guidance import explain
class Contract(unittest.TestCase):
    def test_compatible_envelope(self):
        r=request("MainCore","auth.validate",{"secret":"never-return-in-error-detail"})
        def fail():raise Fault("ACCESS_DENIED","Denied")
        x=reply(r,fail)
        self.assertEqual(x["code"],"ACCESS_DENIED")
        self.assertEqual(x["message"],"Denied")
        d=x["error"]
        self.assertEqual(d["http_status"],403)
        self.assertEqual(d["http_status_kind"],"advisory_equivalent")
        self.assertEqual(d["location"]["component"],"MainCore")
        self.assertEqual(d["trace_id"],r["trace_id"])
        self.assertNotIn("never-return",str(d))
    def test_nested_origin(self):
        outer=request("D","list.inspect",{})
        inner=request("G","de.snapshot",{},outer["trace_id"])
        d=envelope("REVISION_CHANGED",inner)
        def fail():raise Fault("REVISION_CHANGED","changed",d)
        x=reply(outer,fail)
        self.assertEqual(x["error"]["location"]["component"],"G")
        self.assertEqual(x["error"]["request_id"],inner["request_id"])
        self.assertEqual(x["request_id"],outer["request_id"])
    def test_unknown_unmapped(self):
        d=describe("NOT_A_CURATED_CODE")
        self.assertIsNone(d["http_status"]);self.assertFalse(d["curated"])
    def test_foreign_trace_rejected(self):
        r=request("D","list.inspect",{})
        d=envelope("ACCESS_DENIED",request("G","de.snapshot",{}))
        self.assertEqual(from_response("ACCESS_DENIED",d,r)["location"]["component"],"D")
    def test_help(self):
        d=explain("ACCESS_DENIED");self.assertEqual(d["http_status"],403);self.assertFalse(d["auto_execute"])
    def test_index_examples_validate(self):
        from linker.de_index_wire import OPS,validate
        from plugins.CLIHelp.guidance import index_example
        for plugin in ("d","e"):
            for op in OPS:
                p=index_example(plugin+" index "+op)
                self.assertIsNotNone(p);validate(plugin.upper(),op,p)
    def test_internal_suppression(self):
        r=request("G","de.snapshot",{})
        def fail():raise RuntimeError("secret")
        self.assertNotIn("secret",str(reply(r,fail)))
if __name__=="__main__":unittest.main()
