"""DE source bridge contract tests. Real signed integration is in test_de_fg_mount02."""
import unittest
from unittest.mock import patch
from common import Fault
from linker.de_abc_read import read,read_command

class SourceBridge(unittest.TestCase):
    def setUp(self):
        self.m=dict(S="S",F="F",V="a"*64,I=2)
        def p(w):return dict(S="S",F="F",V="b"*64,L=1,W=w)
        self.target=dict(kind="coordinate_range",start=p(1),end=p(5))
        self.kw=dict(coordinate_version="byte-gap/fixture",binding_token="binary/fixture")
    def fault(self,code,fn,*a,**kw):
        with self.assertRaises(Fault) as exc:fn(*a,**kw)
        self.assertEqual(exc.exception.code,code)
    def test_precise_command(self):
        cmd=read_command(self.target,self.m,"op",**self.kw)
        self.assertEqual(cmd["location_code"],"11")
        self.assertEqual(cmd["target"]["start"]["V"],"b"*64)
        self.assertEqual(cmd["expected_current_revision"],"a"*64)
        self.assertEqual(cmd["expected_iteration"],2)
    def test_reject_unbound_point_or_resource(self):
        self.fault("UNSUPPORTED_TARGET",read_command,self.target,self.m,"op",
                   coordinate_version="unicode-codepoint/1",binding_token="binary/fixture")
        self.fault("UNSUPPORTED_TARGET",read_command,dict(kind="coordinate",point=self.target["start"]),self.m,"op",**self.kw)
        self.fault("INVALID_REQUEST",read_command,self.target,dict(self.m,F="other"),"op",**self.kw)
    def test_no_delivery_on_invalid_response(self):
        from base64 import b64encode
        good=dict(status="READ",encoding="base64",V=self.m["V"],ranges=[[1,3]],data=b64encode(b"ab").decode())
        with patch("linker.de_abc_read.call",return_value=good) as port:
            result=read(self.target,self.m,"op",session={},**self.kw)
            self.assertEqual(result["data"],b"ab")
            self.assertEqual(port.call_args.args[:2],("MainCore","abc.execute"))
        for bad in (dict(good,V="c"*64),dict(good,ranges=[[1,3],[2,4]]),dict(good,data="????")):
            with patch("linker.de_abc_read.call",return_value=bad):
                self.fault("PROTOCOL_ERROR",read,self.target,self.m,"op",session={},**self.kw)
        with patch("linker.de_abc_read.call",side_effect=Fault("ACCESS_DENIED","denied")):
            self.fault("ACCESS_DENIED",read,self.target,self.m,"op",session={},**self.kw)
