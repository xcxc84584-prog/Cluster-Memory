"""Stage 01 pure contract tests; no live state, no native I/O."""
import copy, unittest
from common import Fault
from linker.abc_wire import CONTRACT, decode, location, u64
from plugins.A.tasks.A_T001 import execute as normalize
from plugins.B.tasks.B_T001 import execute as authorize
from plugins.C.tasks.C_T001 import execute as locate

class ABCStage1(unittest.TestCase):
    def command(self):
        return dict(contract_version=CONTRACT,operation_id="test-1",operation="READ",
                    target=dict(kind="coordinate",point=dict(S="s",F="f",L=1,W=1,V="a"*64)))
    def fault(self,code,fn,*args):
        with self.assertRaises(Fault) as got: fn(*args)
        self.assertEqual(got.exception.code,code)
    def test_codes(self):
        for i,s in enumerate(("00","01","10","11")):
            p=self.command(); p["location_code"]=s
            self.assertEqual(int(location(s)),i)
            self.assertEqual(normalize(p)["command"]["location_code"],s)
        for s in (0,1,True,None,"1","001","12"," 10","PRECISE"):
            self.fault("INVALID_LOCATION_CODE",location,s)
    def test_default_and_explicit_mutation(self):
        p=self.command()
        self.assertEqual(normalize(p)["command"]["location_code"],"10")
        p["operation"]="DELETE"
        self.fault("INVALID_LOCATION_CODE",normalize,p)
        p["location_code"]="11"
        self.assertFalse(normalize(p)["executed"])
    def test_old_fields_rejected(self):
        p=self.command(); p["location_mode"]="PRECISE"
        self.fault("INVALID_REQUEST",normalize,p)
        p=self.command(); p["range_policy"]="SURVIVORS"
        self.fault("INVALID_REQUEST",normalize,p)
    def test_integer_types_and_bounds(self):
        for x in (True,1.0,"01",-1,1<<53):
            with self.assertRaises(Fault): u64(x,1)
        self.assertEqual(u64(str((1<<64)-1)),str((1<<64)-1))
        self.fault("OUT_OF_BOUNDS",u64,str(1<<64))
    def test_duplicate_keys(self):
        self.fault("INVALID_REQUEST",decode,b'{"location_code":"00","location_code":"11"}')
    def test_ranges(self):
        p=self.command(); a=p["target"]["point"]; b=copy.deepcopy(a); b["W"]=2
        p["target"]=dict(kind="coordinate_range",start=a,end=b)
        self.assertEqual(normalize(p)["command"]["target"]["end"]["W"],2)
        b["F"]="different"
        self.fault("INVALID_REQUEST",normalize,p)
    def test_no_grant(self):
        p=normalize(self.command())["command"]
        self.fault("AUTHORIZATION_UNAVAILABLE",authorize,p)
        self.fault("PERMIT_VERIFICATION_UNAVAILABLE",locate,p)
    def test_unknown_operation(self):
        p=self.command(); p["operation"]="WHITELIST_UPDATE"
        self.fault("UNSUPPORTED_OPERATION",normalize,p)
    def test_no_payload_for_read(self):
        p=self.command(); p["data_ref"]={}
        self.fault("INVALID_REQUEST",normalize,p)
    def test_path_traversal(self):
        p=self.command(); p["target"]=dict(kind="filename",storage="s",name="../x",scope="whole")
        self.fault("INVALID_REQUEST",normalize,p)

if __name__=="__main__": unittest.main()
