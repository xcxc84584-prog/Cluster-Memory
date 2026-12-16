"""Trusted-local lifecycle. Only the lock holder launches URLs. No PID signalling."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import re
import subprocess
import sys
import threading
import time
import webbrowser
from common import call, Fault, require, ROOT, state_dir
import security_client as auth

VERSION="0.3.4-dev.trusted-local"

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

def read_control(path):
    """Bound local control reads; never follow a symbolic link or reparse point."""
    import stat
    meta=path.lstat()
    require(stat.S_ISREG(meta.st_mode) and not getattr(meta,"st_file_attributes",0)&0x400,
            "INVALID_CONFIG","Unsafe runtime control file")
    with path.open("rb") as stream:
        raw=stream.read(4097)
    require(len(raw)<=4096,"INVALID_CONFIG","Runtime control file too large")
    def unique(pairs):
        result={}
        for key,value in pairs:
            require(key not in result,"INVALID_CONFIG","Duplicate runtime control field")
            result[key]=value
        return result
    result=json.loads(raw,object_pairs_hook=unique)
    require(type(result) is dict,"INVALID_CONFIG","Runtime control object required")
    return result

def valid_state(data):
    require(set(data)=={"state","run","port","version"} and data["state"] in ("starting","running","draining")
            and type(data["run"]) is str and re.fullmatch("[0-9a-f]{32}",data["run"])
            and data["version"]==VERSION and (data["port"] is None or type(data["port"]) is int and 1<=data["port"]<=65535),
            "INVALID_CONFIG","Invalid runtime identity")
    return data

def current():
    folder=directory()
    try:
        with lease(folder):
            # A marker left by an exited lock holder is evidence of an
            # interrupted lifecycle, not authority to initialize or reset.
            if os.path.lexists(folder/"instance.json"):
                return {"state":"recovery-required"}
            return {"state":"stopped"}
    except Fault:
        try:
            return valid_state(read_control(folder/"instance.json"))
        except (Fault,ValueError,KeyError,OSError,TypeError):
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
        require(not os.path.lexists(meta),"RECOVERY_REQUIRED","Previous runtime exited without a clean stop")
        run=secrets.token_hex(16)
        state=dict(state="starting",run=run,port=None,version=VERSION)
        server=None
        def close():
            if server:
                server.shutdown()
                server.server_close()
        clean=False
        try:
            write(meta,state)
            initialize()
            state["state"]="running"
            write(meta,state)
            while True:
                for file in folder.glob(run+"-*.request"):
                    reply=file.with_suffix(".reply")
                    try:
                        require(re.fullmatch(run+r"-[0-9a-f]{32}\.request",file.name),"INVALID_CONFIG","Invalid control name")
                        msg=read_control(file)
                        require(set(msg)=={"op","port","at"} and type(msg["at"]) in (int,float) and abs(time.time()-msg["at"])<20,"RUNTIME_BUSY","Invalid or expired control")
                        if msg["op"]=="ping":
                            write(reply,state)
                            continue
                        if msg["op"]=="stop":
                            write(meta,dict(state,state="draining"))
                            clean=True
                            return
                        require(msg["op"]=="ui","INVALID_REQUEST","Unknown control")
                        port=msg["port"]
                        require(type(port) is int and 0<=port<=65535,"INVALID_ARGUMENT","Invalid port")
                        if not server:
                            from plugins.HTTPGateway.runtime import create_server
                            try:server,bootstrap=create_server(port,owner_review=True)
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
            if clean:meta.unlink(missing_ok=True)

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
    require(state["state"]!="recovery-required","RECOVERY_REQUIRED","Previous runtime exited without a clean stop; preserve state and inspect recovery guidance")
    if state["state"]=="stopped":
        if op=="stop":return state
        options={"creationflags":0x08000000} if os.name=="nt" else {"start_new_session":True}
        child=subprocess.Popen([sys.executable,"-m","web_supervisor"],cwd=ROOT,stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**options)
        while time.monotonic()<deadline:
            state=current()
            if state["state"]=="running":break
            if child.poll() is not None and state["state"] in ("stopped","recovery-required"):
                raise Fault("RUNTIME_UNAVAILABLE","Startup failed; check state and run cm doctor")
            time.sleep(.1)
    while state["state"]=="starting" and time.monotonic()<deadline:
        time.sleep(.1)
        state=current()
    require(state["state"]!="recovery-required","RECOVERY_REQUIRED","Previous runtime exited without a clean stop")
    require(state["state"]=="running","RUNTIME_BUSY","Runtime starting or draining")
    target=directory()/(state["run"]+"-"+secrets.token_hex(16)+".request")
    reply=target.with_suffix(".reply")
    write(target,dict(op="ping" if op=="start" else op,port=port,at=time.time()))
    try:
        while time.monotonic()<deadline:
            if reply.exists():
                data=read_control(reply)
                if "error" in data:raise Fault(data["error"],"Local UI unavailable; check port and desktop session")
                data=valid_state(data)
                require(data["run"]==state["run"] and data["state"]=="running","RUNTIME_BUSY","Runtime identity changed")
                return data
            live=current()
            if op=="stop" and live["state"]=="stopped":return {"state":"stopped"}
            require(live["state"]!="recovery-required","RECOVERY_REQUIRED","Runtime exited without a clean stop")
            require(live.get("run",state["run"])==state["run"],"RUNTIME_BUSY","Runtime identity changed")
            time.sleep(.1)
        raise Fault("RUNTIME_BUSY","Control timed out; check cm doctor")
    finally:
        target.unlink(missing_ok=True)
        reply.unlink(missing_ok=True)

if __name__=="__main__":
    serve()

