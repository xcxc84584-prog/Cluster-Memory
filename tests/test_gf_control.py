"""Opt-in MainCore control transport, with isolated foreground broker."""
import hashlib,json,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FMT="builtin-local@1.0.0"
@unittest.skipUnless(os.name=="nt","Windows named pipe")
class Control(unittest.TestCase):
    def test_reuse_and_no_replay(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/"allowed";root.mkdir()
            src=root/"sample.txt";raw=b"a"*(2<<20)+b"\r\n"+"中".encode();src.write_bytes(raw)
            env=dict(os.environ,CM_HOME=str(Path(t)/"state"),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot",PYTHONUTF8="1",CM_GF_ENGINE="auto")
            fast=dict(env,CM_GF_CONTROL="pipe")
            def cmd(*args,e=env,ok=True):
                p=subprocess.run([sys.executable,str(ROOT/"cm.py"),*args],cwd=ROOT,env=e,text=True,encoding="utf8",capture_output=True,timeout=125)
                r=json.loads(p.stdout);self.assertEqual(p.returncode==0,ok,(args,r,p.stderr));return r["result"] if ok else r["code"]
            cmd("init","--root",str(root));cmd("g","space","mount","--id","demo","--source",str(src))
            self.assertEqual(cmd("status",e=fast,ok=False),"RUNTIME_UNAVAILABLE")
            broker=subprocess.Popen([sys.executable,str(ROOT/"cm.py"),"runtime","serve"],cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(40):
                    try:
                        if cmd("runtime","status")["state"]=="running":break
                    except Exception:time.sleep(.15)
                else:self.fail("broker unavailable")
                cmd("f","function","bind","--format",FMT,"--function","utf8@1.0.0","--coordinate-version","unicode-codepoint/1",e=fast)
                loc=["--id","demo","--format",FMT]
                before=cmd("runtime","status")["workers"]["MainCore"]
                rg=cmd("f","range-verify",*loc,"--offset","0","--length",str(len(raw)),e=fast)
                self.assertEqual(rg["sha256"],hashlib.sha256(raw).hexdigest())
                r=cmd("f","index","build",*loc,"--offset","0","--length",str(len(raw)),e=fast)
                self.assertTrue(r["complete"]);self.assertEqual(r["producer_engine"],"cpp20-pipe-pipeline")
                c=cmd("f","index","locate",*loc,"--direction","calculate","--address",str(len(raw)-3),e=fast)
                self.assertEqual((c["coordinate"]["L"],c["coordinate"]["W"]),(2,1))
                after=cmd("runtime","status")["workers"]["MainCore"]
                self.assertEqual(before["pid"],after["pid"]);self.assertEqual(after["starts"],1);self.assertGreater(after["calls"],before["calls"])
                print("GF_CONTROL_JSON="+json.dumps(dict(before_calls=before["calls"],after_calls=after["calls"],starts=after["starts"],range_seconds=rg["elapsed_seconds"],build_seconds=r["build_seconds"],header_ns=rg["consumer_profile"]["header_ns"])),flush=True)
                cmd("runtime","stop");broker.wait(timeout=20)
                self.assertEqual(cmd("status",e=fast,ok=False),"RUNTIME_UNAVAILABLE")
                self.assertTrue(cmd("status"))
            finally:
                if broker.poll() is None:
                    try:cmd("runtime","stop");broker.wait(timeout=10)
                    except Exception:broker.kill();broker.wait()
if __name__=="__main__":unittest.main(verbosity=2)
