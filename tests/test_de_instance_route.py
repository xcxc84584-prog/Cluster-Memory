"""Managed instance integration, isolated signed sessions and real ABC pipeline."""
import base64,hashlib,json,secrets,sqlite3,time,unittest
from contextlib import closing
from unittest.mock import patch
from common import Fault,request
from security_wire import mac,canonical
from maincore.__main__ import dispatch
from linker.abc_apm_fixture import run,fixture_takeover
from linker.apm_owner import apply,apply_gap
from linker.apm_owner_wire import DOMAIN,GAP_DOMAIN
from linker.de_managed_declarations import empty,encode,append_event
from plugins.de_declaration_state import State
import test_de_managed_route as managed

class InstanceSemantics(unittest.TestCase):
    def test_generation_reference_and_tombstone(self):
        for plugin in ("D","E"):
            doc=empty(plugin,"s");st=State(doc)
            st.apply("create",dict(operation_id="decl",id="auth",name="Auth",description="d"))
            a=dict(S="src",F="f",L=1,W=1,V="a"*64)
            e=dict(kind="coordinate_range",start=a,end=dict(a,W=3))
            d=dict(id="d",element=e)
            ref=dict(id="auth",revision=1)
            body=dict(declaration=ref,data=[d]) if plugin=="D" else dict(key=e,data=[d],describe=[dict(target="d",declaration=ref)])
            b=dict(id="i",operation_id="create",instance=body)
            self.assertEqual(st.apply("instance.create",b)[0]["generation"],1)
            self.assertFalse(st.apply("instance.create",b)[1])
            with self.assertRaises(Fault):st.apply("instance.update",dict(b,operation_id="u",expected=2))
            self.assertEqual(st.apply("instance.update",dict(b,operation_id="u",expected=1))[0]["generation"],2)
            st.apply("deactivate",dict(operation_id="revoke",ref=ref,state="REVOKED"))
            with self.assertRaises(Fault):st.apply("instance.get",dict(id="i"))
            st.apply("instance.delete",dict(id="i",operation_id="del",expected=2))
            with self.assertRaises(Fault):st.apply("instance.create",dict(b,operation_id="again"))
            self.assertIn("i",State(doc).tombstones)

class InstanceRoute(unittest.TestCase):
    def prepare(self,plugin):
        self.m=managed.ManagedRoute();self.m.plugin=plugin;self.m.seed_declaration=True
        self.m.setUp();self.addCleanup(self.m.doCleanups)
        self.x=self.m.x;self.g=self.m.g;self.plugin=plugin
        self.x.grant(plugin,"s","1101_auto","1101_auto")
        self.eid=self.m.eid;self.sid=self.m.sess["session_id"]
        self.g.fixture_session("source","data",self.eid,self.sid,"1101",True)
        data=b"ABCDEFGH"
        cmd=dict(contract_version="abc-command/2",operation_id="seed-source",operation="CREATE",
                 target=dict(kind="filename",storage="source",name="data",scope="whole"),
                 location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",
                 data_ref=dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary"))
        self.src=run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),data,
                     self.g.fixture_source(self.eid,self.sid,cmd,data,"generated",100))["manifest"]
        from maincore.de_managed_binding import target_schema
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            p=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
            p["de_instance_enabled"]=True
            p["de_retrieval_enabled"]=True
            p["de_maintenance_enabled"]=True
            p["de_rds_enabled"]=True
            p["de_dfcs_enabled"]=True
            p["de_watch_enabled"]=True
            p["de_owner_binding_enabled"]=True
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
            target_schema(c)
            c.execute("INSERT INTO de_instance_target VALUES(?,?,?,?,?,?,?)",
                      (self.eid,self.m.tecc,plugin,"s",p["policy_version"],"source","data"))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        self.owner=Ed25519PrivateKey.generate()
        with self.g.db(True) as c:
            c.execute("INSERT INTO apm_owner_authority VALUES(1,?,?,?,1)",
                      ("instance-test",1,self.owner.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))
    def call(self,action,body):
        p=dict(plugin=self.plugin,scope="s",action="instance."+action,body=body)
        r=request("MainCore","de.instance",p)
        r["auth"]=dict(session_id=self.sid,tag=mac(self.m.sess["secret"],{"session_id":self.sid,"request":r}))
        return dispatch(r)["result"]
    def body(self):
        a=dict(S="source",F="data",V=self.src["V"],L=1,W=1)
        e=dict(kind="coordinate_range",start=a,end=dict(a,W=4))
        ref=dict(id="auth",revision=1);data=[dict(id="d",element=e)]
        b=dict(declaration=ref,data=data) if self.plugin=="D" else dict(key=e,data=data,describe=[dict(target="d",declaration=ref)])
        return dict(id="i",operation_id="instance-create",instance=b)
    def approve_latest(self,doc,next_action=None,next_body=None):
        m=self.g.inspect("S","F");o=m["next_origin"]-1
        rec=self.g.fixture_record("S","F",o);now=int(time.time())
        b=dict(contract="owner-approval/1",deployment="instance-test",key_epoch=1,S="S",F="F",
               V=m["V"],I=m["I"],P=m["P"],origin=o,start=0,end=rec["length"],permission="1000_auto",
               nonce=secrets.token_hex(16),issued=now,expires=now+30)
        apply(self.g,b,self.owner.sign(DOMAIN+canonical(b)).hex())
        if next_action:
            raw=encode(doc);State(doc).apply("instance."+next_action,next_body)
            pos,_,_=append_event(raw,doc);m=self.g.inspect("S","F");now=int(time.time())
            gap=dict(contract="owner-gap/1",deployment="instance-test",key_epoch=1,S="S",F="F",
                     V=m["V"],I=m["I"],P=m["P"],position=pos,permission="0100_auto",
                     nonce=secrets.token_hex(16),issued=now,expires=now+30)
            apply_gap(self.g,gap,self.owner.sign(GAP_DOMAIN+canonical(gap)).hex())
    def fault(self,code,fn,*args):
        self.x.fault(code,fn,*args)
    def test_tag_create_get_update_delete(self):
        self.prepare("D");b=self.body()
        self.assertEqual(self.call("create",b)["generation"],1)
        self.fault("ACCESS_DENIED",self.call,"get",dict(id="i"))
        doc=empty("D",self.m.scope);st=State(doc)
        st.apply("create",self.x.create_body());st.apply("instance.create",b)
        u=dict(b,operation_id="instance-update",expected=1)
        self.approve_latest(doc,"update",u)
        self.assertEqual(self.call("get",dict(id="i"))["body"],b["instance"])
        self.assertEqual(self.call("update",u)["generation"],2)
        d=dict(id="i",operation_id="instance-delete",expected=2)
        self.approve_latest(doc,"delete",d)
        self.assertTrue(self.call("delete",d)["deleted"])
        self.approve_latest(doc)
        self.fault("INSTANCE_NOT_FOUND",self.call,"get",dict(id="i"))
    def test_grammar_and_source_revocation(self):
        self.prepare("E");b=self.body()
        self.assertEqual(self.call("create",b)["generation"],1)
        self.approve_latest(None)
        self.assertEqual(self.call("get",dict(id="i"))["body"],b["instance"])
        fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
        self.fault("ACCESS_DENIED",self.call,"get",dict(id="i"))
    def test_scope_and_target_fence(self):
        self.prepare("D");b=self.body()
        self.x.grant("D","s","1101_auto","0000_auto")
        self.fault("ACCESS_DENIED",self.call,"create",b)
        self.x.grant("D","s","1101_auto","1101_auto")
        from maincore.abc_beta import execute as actual
        def race(c,r,*args,**kw):
            if r["payload"]["command"]["operation"]=="INSERT":
                fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
            return actual(c,r,*args,**kw)
        with patch("maincore.de_managed.abc_execute",side_effect=race):
            self.fault("VERSION_CONFLICT",self.call,"create",b)
        self.assertEqual(self.g.inspect("S","F"),self.m.m)

    def test_unregistered_stale_and_invalid_sources(self):
        self.prepare("D");b=self.body()
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            c.execute("DELETE FROM de_instance_target")
        self.fault("ACCESS_DENIED",self.call,"create",b)
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            c.execute("INSERT INTO de_instance_target VALUES(?,?,?,?,?,?,?)",
                      (self.eid,self.m.tecc,"D","s",1,"source","data"))
        e=b["instance"]["data"][0]["element"]
        e["start"]["V"]=e["end"]["V"]="a"*64
        self.fault("VERSION_CONFLICT",self.call,"create",b)
        e["start"]["V"]=e["end"]["V"]=self.src["V"];e["end"]["W"]=100
        self.fault("OUT_OF_BOUNDS",self.call,"create",b)
        self.assertEqual(self.g.inspect("S","F"),self.m.m)

    def test_tag_query_historical_survivors(self):
        self.prepare("D");b=self.body()
        self.call("create",b);self.approve_latest(None)
        q=dict(key=dict(id="auth",revision=1),limit=1)
        out=self.call("query",q)
        self.assertEqual(base64.b64decode(out["items"][0]["data"][0]["data"]),b"ABC")
        self.assertEqual(self.call("query",dict(q,cursor=out["next"]))["items"],[])
        self.fault("VERSION_CONFLICT",self.call,"query",dict(q,cursor=dict(out["next"],V="a"*64)))
        from linker.abc_managed_resource import insert
        cmd=insert(self.src,1,"insert-source",b"X")
        new=run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),b"X",
                self.g.fixture_source(self.eid,self.sid,cmd,b"X","generated",100))["manifest"]
        out=self.call("query",q);d=out["items"][0]["data"][0]
        self.assertEqual(base64.b64decode(d["data"]),b"ABC")
        self.assertEqual(d["coverage"],"COMPLETE")
        self.assertEqual(d["state"],"REPROJECTED")
        self.assertEqual([(e["start"]["W"],e["end"]["W"]) for e in d["elements"]],[(1,2),(3,5)])
        self.assertTrue(all(e["start"]["V"]==new["V"] for e in d["elements"]))
        self.assertFalse(out["persisted_repair"])
        ev=d["origin_evidence"]
        self.assertEqual(ev["sha256"],hashlib.sha256(b"ABC").hexdigest())
        self.assertEqual(ev["V"],new["V"])
        self.assertEqual(sum(x["end"]-x["start"] for x in ev["spans"]),3)
        self.assertTrue(all(x["origin"]==self.src["next_origin"]-1 for x in ev["spans"]))
    def test_grammar_query_modes(self):
        self.prepare("E");b=self.body();self.call("create",b);self.approve_latest(None)
        key=b["instance"]["key"]
        for mode,query in (("EXACT",key),("CONTAINS",dict(key,end=dict(key["end"],W=3))),
                           ("WITHIN",dict(key,end=dict(key["end"],W=5))),
                           ("OVERLAP",dict(key,start=dict(key["start"],W=3),end=dict(key["end"],W=5)))):
            out=self.call("query",dict(key=query,mode=mode))
            self.assertEqual(len(out["items"]),1)
            item=out["items"][0];self.assertNotIn("data",item["key"])
            self.assertEqual(item["describe"],b["instance"]["describe"])
            self.assertEqual(base64.b64decode(item["data"][0]["data"]),b"ABC")
    def test_query_final_source_revocation(self):
        self.prepare("D");b=self.body();self.call("create",b);self.approve_latest(None)
        from maincore.abc_beta import execute as actual
        def race(c,r,*args,**kw):
            out=actual(c,r,*args,**kw)
            if r["payload"]["command"]["operation_id"].startswith("de-query-"):
                fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
            return out
        with patch("maincore.de_managed.abc_execute",side_effect=race):
            self.fault("VERSION_CONFLICT",self.call,"query",dict(key=dict(id="auth",revision=1)))
        self.fault("ACCESS_DENIED",self.call,"query",dict(key=dict(id="auth",revision=1)))
    def test_query_explicit_opt_in(self):
        self.prepare("D")
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            p=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
            p["de_retrieval_enabled"]=False
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
        self.fault("FEATURE_DISABLED",self.call,"query",dict(key=dict(id="auth",revision=1)))

    def test_query_partial_and_deleted_mapping_isolation(self):
        self.prepare("D");b=self.body();self.call("create",b);self.approve_latest(None)
        from linker.abc_managed_resource import command
        def remove(m,start,end,oid):
            cmd=command(m,"DELETE",oid)
            cmd["target"]["start"]["W"]=start
            cmd["target"]["end"]["W"]=end
            return run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),b"",None,100)["manifest"]
        meta=self.g.inspect("S","F")
        q=dict(key=dict(id="auth",revision=1))
        m=remove(self.src,2,3,"delete-b")
        d=self.call("query",q)["items"][0]["data"][0]
        self.assertEqual(d["coverage"],"PARTIAL")
        self.assertEqual(base64.b64decode(d["data"]),b"AC")
        remove(m,1,3,"delete-ac")
        self.fault("MAPPING_QUARANTINED",self.call,"query",q)
        self.assertEqual(self.g.inspect("S","F"),meta)
    def test_grammar_split_key_isolation(self):
        self.prepare("E");b=self.body();self.call("create",b);self.approve_latest(None)
        from linker.abc_managed_resource import insert
        cmd=insert(self.src,1,"split-key",b"X")
        run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),b"X",
            self.g.fixture_source(self.eid,self.sid,cmd,b"X","generated",100))
        meta=self.g.inspect("S","F")
        self.fault("MAPPING_QUARANTINED",self.call,"query",dict(key=b["instance"]["key"]))
        self.assertEqual(self.g.inspect("S","F"),meta)

    def ticket(self):
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c:
            return c.execute("SELECT generation,state,reason FROM de_maintenance WHERE iid='i'").fetchone()
    def test_maintenance_keep_and_repair(self):
        self.prepare("D");b=self.body();self.call("create",b)
        doc=empty("D",self.m.scope);st=State(doc)
        st.apply("create",self.x.create_body());st.apply("instance.create",b)
        self.approve_latest(doc,"update",dict(b,operation_id="placeholder",expected=1))
        body=dict(id="i",expected=1,operation_id="repair")
        self.assertEqual(self.call("maintain",body)["state"],"KEEP")
        self.assertEqual(self.ticket(),(1,"KEEP","VERIFIED"))
        from linker.abc_managed_resource import insert
        cmd=insert(self.src,1,"maintenance-split",b"X")
        new=run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),b"X",
                self.g.fixture_source(self.eid,self.sid,cmd,b"X","generated",100))["manifest"]
        out=self.call("maintain",body)
        self.assertEqual((out["state"],out["generation"]),("REPAIRED",2))
        self.assertEqual(self.ticket(),(1,"REPAIRED","VERIFIED"))
        self.approve_latest(None)
        repaired=self.call("get",dict(id="i"))
        self.assertEqual(repaired["generation"],2)
        data=repaired["body"]["data"]
        self.assertEqual(data[0]["id"],"d");self.assertTrue(data[1]["id"].startswith("split-"))
        self.assertTrue(all(x["element"]["start"]["V"]==new["V"] for x in data))
        # Simulate crash after authoritative append but before advisory completion.
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as db,db:
            db.execute("UPDATE de_maintenance SET state='PENDING' WHERE iid='i'")
        before=self.g.inspect("S","F")
        recovered=self.call("maintain",body)
        self.assertEqual(recovered,dict(id="i",generation=2,state="REPAIRED",recovered=True))
        self.assertEqual(self.ticket(),(1,"REPAIRED","VERIFIED"))
        self.assertEqual(self.g.inspect("S","F"),before)
        self.fault("GENERATION_CONFLICT",self.call,"maintain",dict(body,operation_id="other"))
    def test_maintenance_denied_is_retry_not_delete(self):
        self.prepare("D");self.call("create",self.body());self.approve_latest(None)
        meta=self.g.inspect("S","F")
        fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
        self.fault("ACCESS_DENIED",self.call,"maintain",dict(id="i",expected=1,operation_id="repair"))
        self.assertEqual(self.ticket(),(1,"RETRY","ACCESS_DENIED"))
        self.assertEqual(self.g.inspect("S","F"),meta)
    def test_maintenance_split_key_quarantine(self):
        self.prepare("E");self.call("create",self.body());self.approve_latest(None)
        from linker.abc_managed_resource import insert
        cmd=insert(self.src,1,"maintenance-key-split",b"X")
        run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),b"X",
            self.g.fixture_source(self.eid,self.sid,cmd,b"X","generated",100))
        meta=self.g.inspect("S","F")
        self.fault("MAPPING_QUARANTINED",self.call,"maintain",dict(id="i",expected=1,operation_id="repair"))
        self.assertEqual(self.ticket(),(1,"QUARANTINED","MAPPING_QUARANTINED"))
        self.assertEqual(self.g.inspect("S","F"),meta)

    def test_rds_signed_query_ack_rollback(self):
        self.prepare("D");self.call("create",self.body());self.approve_latest(None)
        sid=self.call("rds.begin",{})["session"]
        q=dict(key=dict(id="auth",revision=1),rds_session=sid)
        def receipt(x):return {k:x["rds"][k] for k in ("session","receipt","digest")}
        a=self.call("query",q)
        self.assertEqual(a["rds"]["delivered_bytes"],3)
        self.assertEqual(base64.b64decode(a["items"][0]["data"][0]["delivery"][0]["data"]),b"ABC")
        self.fault("RDS_PENDING",self.call,"query",q)
        self.call("rds.rollback",receipt(a))
        b=self.call("query",q);self.assertEqual(b["rds"]["delivered_bytes"],3)
        self.call("rds.ack",receipt(b))
        d=self.call("query",q)
        self.assertEqual(d["rds"]["delivered_bytes"],0)
        self.assertEqual(d["rds"]["suppressed_bytes"],3)
        self.assertEqual(d["items"][0]["data"][0]["delivery"],[])
        self.call("rds.ack",receipt(d))
        plain=self.call("query",dict(key=q["key"]))
        self.assertEqual(base64.b64decode(plain["items"][0]["data"][0]["data"]),b"ABC")
        self.call("rds.end",dict(session=sid))
        self.fault("RDS_SESSION_UNAVAILABLE",self.call,"query",q)
    def test_rds_never_bypasses_fresh_source_authorization(self):
        self.prepare("D");self.call("create",self.body());self.approve_latest(None)
        sid=self.call("rds.begin",{})["session"]
        q=dict(key=dict(id="auth",revision=1),rds_session=sid)
        a=self.call("query",q)
        self.call("rds.ack",{k:a["rds"][k] for k in ("session","receipt","digest")})
        fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
        self.fault("ACCESS_DENIED",self.call,"query",q)
        self.x.grant("D","s","1101_auto","0000_auto")
        self.fault("ACCESS_DENIED",self.call,"rds.begin",{})
    def test_rds_feature_disabled(self):
        self.prepare("D")
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            p=json.loads(c.execute("SELECT val FROM policy WHERE key='active'").fetchone()[0])
            p["de_rds_enabled"]=False
            c.execute("UPDATE policy SET val=? WHERE key='active'",(json.dumps(p),))
        self.fault("FEATURE_DISABLED",self.call,"rds.begin",{})

    def flow_body(self,id,mode="DD",delay=0):
        return dict(id=id,mode=mode,delay=delay,request=dict(action="instance.query",body=dict(key=dict(id="auth",revision=1))))
    def test_dfcs_signed_dd_and_ack(self):
        self.prepare("D");self.call("create",self.body());self.approve_latest(None)
        b=self.flow_body("dd")
        out=self.call("dfcs.submit",b)
        self.assertEqual(base64.b64decode(out["items"][0]["data"][0]["data"]),b"ABC")
        receipt=dict(id="dd",receipt=out["dfcs"]["receipt"])
        self.assertTrue(self.call("dfcs.submit",b)["duplicate"])
        self.assertFalse(self.call("dfcs.ack",receipt)["duplicate"])
        self.assertTrue(self.call("dfcs.ack",receipt)["duplicate"])
    def test_dfcs_gt_fresh_source_revocation(self):
        self.prepare("D");self.call("create",self.body());self.approve_latest(None)
        self.assertEqual(self.call("dfcs.submit",self.flow_body("gt","GT"))["state"],"PENDING")
        fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
        self.fault("ACCESS_DENIED",self.call,"dfcs.run",dict(id="gt"))
        out=self.call("dfcs.stats",{})
        self.assertEqual(out["pools"][8]["states"],{"PENDING":1})
    def test_dfcs_ud_retries_and_no_rds_reservation(self):
        self.prepare("D");self.call("create",self.body());self.approve_latest(None)
        b=self.flow_body("ud","UD")
        self.assertEqual(self.call("dfcs.submit",b)["state"],"PENDING")
        # Move only the isolated fixture due time, avoiding a wall-clock sleep.
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            c.execute("UPDATE de_dfcs SET due=0 WHERE id='ud'")
        out=self.call("dfcs.run",dict(id="ud"))
        receipt=dict(id="ud",receipt=out["dfcs"]["receipt"])
        self.call("dfcs.rollback",receipt)
        again=self.call("dfcs.run",dict(id="ud"))
        self.assertNotEqual(again["dfcs"]["receipt"],receipt["receipt"])
        self.assertEqual(base64.b64decode(again["items"][0]["data"][0]["data"]),b"ABC")
        self.fault("DELIVERY_CONFLICT",self.call,"dfcs.ack",receipt)
        self.call("dfcs.ack",dict(id="ud",receipt=again["dfcs"]["receipt"]))
        b=self.flow_body("bad","GT");b["request"]["body"]["rds_session"]="a"*32
        self.fault("INVALID_REQUEST",self.call,"dfcs.submit",b)

    def test_watch_scan_keep_and_revoke(self):
        self.prepare("D");self.call("create",self.body());self.approve_latest(None)
        self.assertEqual(self.call("watch.scan",{})["enqueued"],1)
        self.assertEqual(self.call("watch.scan",{})["enqueued"],0)
        self.assertEqual(self.call("watch.run",{})["state"],"KEEP")
        self.assertEqual(self.call("watch.run",{})["state"],"IDLE")
        fixture_takeover(self.g,"source","data",self.src["next_origin"]-1,0,8,"0000_auto")
        self.assertEqual(self.call("watch.scan",{})["enqueued"],1)
        self.assertEqual(self.call("watch.run",{})["state"],"RETRY")
        self.assertEqual(self.call("watch.stats",{})["states"],{"RETRY":1})
        self.x.grant("D","s","1101_auto","1000_auto")
        self.fault("ACCESS_DENIED",self.call,"watch.scan",{})
    def test_watch_repair_source_change(self):
        self.prepare("D");b=self.body();self.call("create",b)
        doc=empty("D",self.m.scope);st=State(doc)
        st.apply("create",self.x.create_body());st.apply("instance.create",b)
        self.approve_latest(doc,"update",dict(b,operation_id="placeholder",expected=1))
        self.assertEqual(self.call("watch.scan",{})["enqueued"],1)
        self.assertEqual(self.call("watch.run",{})["state"],"KEEP")
        from linker.abc_managed_resource import insert
        cmd=insert(self.src,1,"watch-split",b"X")
        run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),b"X",
            self.g.fixture_source(self.eid,self.sid,cmd,b"X","generated",100))
        self.assertEqual(self.call("watch.scan",{})["enqueued"],1)
        out=self.call("watch.run",{})
        self.assertEqual((out["state"],out["generation"]),("REPAIRED",2))
        self.assertEqual(self.call("watch.stats",{})["states"],{"REPAIRED":1})
        self.approve_latest(None)
        self.assertEqual(len(self.call("get",dict(id="i"))["body"]["data"]),2)

    def owner_bind_body(self,action,m,plugin=None,scope="s"):
        now=int(time.time())
        return dict(contract="de-owner-binding/1",deployment="instance-test",key_epoch=1,
                    action=action,eid=self.eid,tecc=self.m.tecc,plugin=plugin or self.plugin,scope=scope,
                    policy_version=1,S=m["S"],F=m["F"],V=m["V"],I=m["I"],P=m["P"],
                    nonce=secrets.token_hex(16),issued=now,expires=now+30)
    def apply_binding(self,b,signature=None,**kw):
        from maincore.de_owner_binding import execute
        from linker.de_owner_binding_wire import DOMAIN
        from maincore.__main__ import db
        return execute(self.g,db,b,signature or self.owner.sign(DOMAIN+canonical(b)).hex(),**kw)
    def test_owner_binding_register_source_and_replay(self):
        self.prepare("D")
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            c.execute("DELETE FROM de_instance_target")
        self.fault("ACCESS_DENIED",self.call,"create",self.body())
        b=self.owner_bind_body("register_source",self.src)
        self.assertEqual(self.apply_binding(b)["status"],"COMMITTED")
        self.fault("REPLAY",self.apply_binding,b)
        self.assertEqual(self.call("create",self.body())["generation"],1)
    def test_owner_binding_existing_metadata_no_new_grant(self):
        self.prepare("D")
        from linker.managed_wire import digest
        private_scope=digest([self.eid,self.m.tecc,"other"])
        data=encode(empty("E",private_scope))
        self.g.fixture_session("S2","F2",self.eid,self.sid,"1101",True)
        cmd=dict(contract_version="abc-command/2",operation_id="seed-other-meta",operation="CREATE",
                 target=dict(kind="filename",storage="S2",name="F2",scope="whole"),
                 location_code="00",coordinate_version="byte-gap/fixture",binding_token="binary/fixture",
                 data_ref=dict(id="d",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="binary"))
        m=run(self.g,self.eid,self.sid,cmd,self.g.fixture_request(self.eid,self.sid,cmd,100),data,
              self.g.fixture_source(self.eid,self.sid,cmd,data,"generated",100))["manifest"]
        b=self.owner_bind_body("bind_metadata",m,"E","other")
        self.fault("ACCESS_DENIED",self.apply_binding,b)
        self.x.grant("E","other","1000_auto","0000_auto")
        self.assertEqual(self.apply_binding(b)["status"],"COMMITTED")
        self.assertEqual(self.x.go(plugin="E",scope="other")["items"],[])
        self.fault("ACCESS_DENIED",self.apply_binding,self.owner_bind_body("register_source",m))
        with closing(sqlite3.connect(self.m.root/"maincore.db")) as c,c:
            c.execute("DELETE FROM de_managed_binding WHERE s='S2'")
        self.fault("BINDING_CONFLICT",self.apply_binding,dict(b,nonce=secrets.token_hex(16)))
    def test_owner_binding_signature_stale_and_expiry(self):
        self.prepare("D")
        from linker.de_owner_binding_wire import DOMAIN
        b=self.owner_bind_body("register_source",self.src)
        self.fault("INVALID_SIGNATURE",self.apply_binding,b,self.owner.sign(DOMAIN+canonical(dict(b,scope="wrong"))).hex())
        self.fault("VERSION_CONFLICT",self.apply_binding,dict(b,P=b["P"]+1))
        from maincore.de_owner_binding import execute
        from maincore.__main__ import db
        expired=dict(b,issued=100,expires=130)
        self.x.fault("PERMIT_EXPIRED",execute,self.g,db,expired,self.owner.sign(DOMAIN+canonical(expired)).hex(),clock=lambda:130)
