"""Measured small-workload cross-process retrieval and CAS, not TB certification."""
import base64,hashlib,json,os,platform,statistics,tempfile,time,unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from common import call,Fault
from security_wire import canonical
import security_client as auth

class Concurrency(unittest.TestCase):
    def test_real_read_and_cas(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{"CM_HOME":t,"CM_TRANSPORT":"oneshot","CM_GF_CONTROL":"oneshot"}):
            key=Ed25519PrivateKey.generate()
            pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
            call("MainCore","init",dict(roots=[],hosts=[],owner_policy_public_key=pub,index_management_enabled=True))
            auth.enroll();eid=auth.identity(auth.key())[0]
            def owner(action,**extra):
                d=call("B","ui.descriptor",{})
                p=dict(contract="managed-owner/1",state_id=d["state_id"],expected_policy_version=d["policy_version"],action=action,**extra)
                p["signature"]=key.sign(canonical(p)).hex()
                return call("B","managed."+action,p)
            owner("bootstrap",max_rwxd="1111")
            owner("replace",grants=[dict(S="S",F="F",environment_id=eid,rwxd="1101",can_create=True)])
            auth.open_session("1101");session=auth.session()
            data=b"0123456789ABCDEF"*4096;sha=hashlib.sha256(data).hexdigest()
            command=dict(contract_version="abc-command/2",operation_id="create",operation="CREATE",target=dict(kind="filename",storage="S",name="F",scope="whole"),location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",data_ref=dict(id="data",encoding="binary",bytes=len(data),sha256=sha))
            m=call("MainCore","abc.execute",dict(command=command,data=base64.b64encode(data).decode("ascii")),session=session)["manifest"]
            owner("adopt",S="S",F="F",V=m["V"],P=m["P"],origin=1,start=0,end=len(data),permission="1101_auto")
            m=owner("inventory",S="S",F="F",after=0,limit=10)["manifest"]
            def point(n):return dict(S="S",F="F",L=1,W=n+1,V=m["V"])
            span=dict(kind="coordinate_range",start=point(0),end=point(len(data)))
            d=dict(id="topic",revision=1)
            b=dict(declaration=d,data=[dict(id="range",element=span)])
            def index(op,p):return call("D","index."+op,p,session=session)
            index("declare",dict(operation_id="decl",id="topic",name="Topic",description="Benchmark"))
            index("put",dict(operation_id="put",id="entry",body=b))
            q=dict(declaration=d,after="",limit=4)
            def retrieve(_):
                started=time.perf_counter()
                result=index("retrieve",q)
                self.assertEqual(result["bytes"],len(data));v=result["items"][0]["data"][0]
                self.assertEqual(v["sha256"],sha);self.assertEqual(base64.b64decode(v["data"],validate=True),data)
                self.assertEqual(v["V"],m["V"])
                return time.perf_counter()-started
            retrieve(0) # warm-up excluded
            start=time.perf_counter()
            with ThreadPoolExecutor(max_workers=2) as pool:latencies=list(pool.map(retrieve,range(6)))
            seconds=time.perf_counter()-start
            # Two independent requests for the same expected generation; at most one commits.
            def update(n):
                try:return index("update",dict(operation_id="cas-"+str(n),id="entry",expected_generation=1,body=b))["generation"]
                except Fault as e:return e.code
            with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(update,range(2)))
            self.assertCountEqual(out,[2,"GENERATION_CONFLICT"])
            self.assertEqual(index("get",dict(id="entry"))["generation"],2)
            # An uncovered second candidate must not release the authorized first candidate.
            bad=dict(declaration=d,data=[dict(id="bad",element=dict(span,start=dict(span["start"],F="missing"),end=dict(span["end"],F="missing")))])
            index("put",dict(operation_id="bad-put",id="entry-unauthorized",body=bad))
            with self.assertRaises(Fault) as err:index("retrieve",q)
            self.assertEqual(err.exception.code,"ACCESS_DENIED")
            self.assertEqual(len(index("query",q)["items"]),2)
            # Report measured end-to-end process/transport performance, not storage-only bandwidth.
            report=dict(schema="cluster-release-measurement/1",platform=platform.platform(),python=platform.python_version(),
                workload="signed-managed-index-retrieve",workers=2,requests=6,bytes_per_request=len(data),total_bytes=len(data)*6,
                wall_seconds=seconds,throughput_bytes_per_second=len(data)*6/seconds,
                latency_ms_median=statistics.median(latencies)*1000,latency_ms_max=max(latencies)*1000,
                integrity="PASS",generation_cas="PASS",unauthorized_mixed_page="DENIED",tb_scale_verified=False)
            print(json.dumps(report,sort_keys=True))
            dest=os.environ.get("CM_RELEASE_METRICS")
            if dest:Path(dest).write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
if __name__=="__main__":unittest.main()
