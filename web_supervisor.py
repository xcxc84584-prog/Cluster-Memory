"""Trusted-local lifecycle. Only the lock holder launches URLs. No PID signalling."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from common import call, Fault, require, ROOT, state_dir
import security_client as auth

VERSION="0.3.3-dev.trusted-local"

def directory():
    folder=state_dir()/"web-runtime"
    folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    return folder

@contextlib.contextmanager
def lease(folder):
    with (folder/"instance.lock").open("a+b") as stream:
        try:
            if os.name=="nt":
                import msvcrt
                if stream.tell()==0:
                    stream.write(b"0")
                    stream.flush()
                stream.seek(0)
                msvcrt.locking(stream.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:
            raise Fault("RUNTIME_BUSY","Instance already locked") from exc
        yield

def write(path,obj):
    auth.atomic(path,json.dumps(obj).encode())

def current():
    folder=directory()
    try:
        with lease(folder):
            return {"state":"stopped"}
    except Fault:
        try:
            data=json.loads((folder/"instance.json").read_bytes())
            require(len(data["run"])==32 and all(x in "0123456789abcdef" for x in data["run"]),
                    "INVALID_CONFIG","Invalid run identity")
            return data
        except (ValueError,KeyError,OSError,TypeError):
            return {"state":"starting"}

def initialize():
    root=state_dir()
    if not (root/"maincore.db").exists():
        require(not any(x.name!="web-runtime" for x in root.iterdir()),"RECOVERY_REQUIRED","Unknown state; refusing initialization")
        call("MainCore","init",{"roots":[],"hosts":[]})
        auth.enroll()
        auth.open_session("1000")
    require(call("MainCore","status",{}).get("maincore")=="ready","NOT_INITIALIZED","Core unavailable")

def serve():
    folder=directory()
    with lease(folder):
        meta=folder/"instance.json"
        meta.unlink(missing_ok=True)
        initialize()
        run=secrets.token_hex(16)
        state=dict(state="running",run=run,port=None,version=VERSION)
        server=None
        def close():
            if server:
                server.shutdown()
                server.server_close()
        try:
            write(meta,state)
            while True:
                for file in folder.glob(run+"-*.request"):
                    reply=file.with_suffix(".reply")
                    try:
                        msg=json.loads(file.read_bytes())
                        require(abs(time.time()-msg["at"])<20,"RUNTIME_BUSY","Expired control")
                        if msg["op"]=="stop":
                            write(meta,dict(state,state="draining"))
                            return
                        require(msg["op"]=="ui","INVALID_REQUEST","Unknown control")
                        port=msg["port"]
                        require(type(port) is int and 0<=port<=65535,"INVALID_ARGUMENT","Invalid port")
                        if not server:
                            from plugins.HTTPGateway.runtime import create_server
                            try:server,bootstrap=create_server(port)
                            except OSError as exc:raise Fault("PORT_BUSY","Cannot bind loopback port") from exc
                            threading.Thread(target=server.serve_forever,daemon=True).start()
                            state["port"]=server.server_port
                            write(meta,state)
                        else:
                            bootstrap=server.issue()
                        url=server.origin+"/?view=local#access="+bootstrap
                        opened=os.startfile(url) is None if os.name=="nt" else webbrowser.open(url)
                        require(opened,"BROWSER_UNAVAILABLE","Open a desktop session and retry cm ui")
                        write(reply,state)
                    except (Fault,OSError,ValueError,KeyError,TypeError) as exc:
                        write(reply,dict(error=getattr(exc,"code","RUNTIME_UNAVAILABLE")))
                    finally:
                        file.unlink(missing_ok=True)
                time.sleep(.1)
        finally:
            close()
            meta.unlink(missing_ok=True)

def control(op,port=8000):
    if op=="version":return {"version":VERSION}
    if op=="doctor":
        return dict(instance=current(),initialized=(state_dir()/"maincore.db").is_file(),
                    assets=call("UI","assets.manifest",{})["integrity"],mode="trusted-local")
    if op=="restart":
        previous=current()
        control("stop")
        return control("ui" if previous.get("port") else "start",previous.get("port") or port)
    require(op in ("start","ui","stop"),"INVALID_ARGUMENT","Unsupported control")
    require(type(port) is int and 0<=port<=65535,"INVALID_ARGUMENT","Invalid port")
    state=current()
    deadline=time.monotonic()+25
    if state["state"]=="stopped":
        if op=="stop":return state
        options={"creationflags":0x08000000} if os.name=="nt" else {"start_new_session":True}
        child=subprocess.Popen([sys.executable,"-m","web_supervisor"],cwd=ROOT,stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**options)
        while time.monotonic()<deadline:
            state=current()
            if state["state"]=="running":break
            if child.poll() is not None and state["state"]=="stopped":
                raise Fault("RUNTIME_UNAVAILABLE","Startup failed; check state and run cm doctor")
            time.sleep(.1)
    require(state["state"]=="running","RUNTIME_BUSY","Runtime starting or draining")
    if op=="start":return state
    target=directory()/(state["run"]+"-"+secrets.token_hex(16)+".request")
    reply=target.with_suffix(".reply")
    write(target,dict(op=op,port=port,at=time.time()))
    try:
        while time.monotonic()<deadline:
            if reply.exists():
                data=json.loads(reply.read_bytes())
                if "error" in data:raise Fault(data["error"],"Local UI unavailable; check port and desktop session")
                return data
            if op=="stop" and current()["state"]=="stopped":return {"state":"stopped"}
            time.sleep(.1)
        raise Fault("RUNTIME_BUSY","Control timed out; check cm doctor")
    finally:
        target.unlink(missing_ok=True)
        reply.unlink(missing_ok=True)

if __name__=="__main__":
    serve()
