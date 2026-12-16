"""Trusted-local Owner review, not an Agent session or an OS sandbox.

A native desktop prompt authorizes exactly one registration mutation. No
approval token, private key, or elevated Agent session is issued. The
registered read scope disappears when the registration is removed.
"""
import json, os, stat, sys
from pathlib import Path
from common import Fault, require, state_dir
from security_wire import canonical
from linker.external_policy_wire import reserved
from .runtime import vu, load_space
from .tasks import G2_T001, G2_T003, G2_T006, G2_T008

OPS=("space.owner.mount","space.owner.unmount","space.owner.children")

def local_source(value):
    require(type(value) is str and 0<len(value)<=4096 and not any(ord(ch)<32 for ch in value)
            and "://" not in value and not value.startswith(("//","\\\\")),
            "INVALID_SOURCE","Use an ordinary absolute local path")
    path=Path(value)
    require(path.is_absolute() and ".." not in path.parts and path.parent!=path,
            "INVALID_SOURCE","Drive or system root cannot be mounted")
    if os.name=="nt":
        import re
        require(re.fullmatch("[A-Za-z]:",path.drive) and all(":" not in part and not part.endswith((" ","."))
            and not re.fullmatch(r"(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])",part.split(".")[0].rstrip(" "),re.I)
            for part in path.parts[1:]),"INVALID_SOURCE","Invalid Windows path")
    try:
        resolved=path.resolve(strict=True)
        require(path==resolved and not reserved(resolved),"INVALID_SOURCE","Use a canonical non-recovery path")
        for part in (resolved,*resolved.parents):
            info=part.lstat()
            require(not stat.S_ISLNK(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400,
                    "INVALID_SOURCE","Linked or reparse source unavailable")
        info=resolved.stat()
    except OSError as exc:raise Fault("SOURCE_NOT_FOUND","Local source unavailable") from exc
    home=state_dir()
    require(not resolved.is_relative_to(home) and not home.is_relative_to(resolved),
            "ACCESS_DENIED","CM state and its ancestors cannot be registered")
    require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),"INVALID_SOURCE","Regular source required")
    return resolved,("directory" if stat.S_ISDIR(info.st_mode) else "file"),(info.st_dev,info.st_ino)

def confirm(title,details):
    # Must be a real desktop decision. Never accept an environment variable,
    # browser flag, CLI argument, or an Agent-supplied confirmation value.
    tcl=Path(sys.base_prefix)/'tcl'
    if (tcl/'tcl8.6'/'init.tcl').is_file() and (tcl/'tk8.6'/'tk.tcl').is_file():
        os.environ['TCL_LIBRARY']=str(tcl/'tcl8.6')
        os.environ['TK_LIBRARY']=str(tcl/'tk8.6')
    try:
        import tkinter as tk
        root=tk.Tk()
    except Exception as exc:raise Fault("APPROVAL_REQUIRED","Owner desktop review unavailable") from exc
    accepted=False
    def approve():
        nonlocal accepted
        accepted=True;root.destroy()
    try:
        root.title(title)
        root.geometry("760x460")
        root.attributes("-topmost",True)
        tk.Label(root,text="Owner review: only approve a source or registration you recognize.",wraplength=700).pack(pady=12)
        box=tk.Text(root,wrap="word");box.pack(fill="both",expand=True,padx=12)
        box.insert("1.0",details);box.configure(state="disabled")
        row=tk.Frame(root);row.pack(pady=12)
        cancel=tk.Button(row,text="Cancel",command=root.destroy);cancel.pack(side="left",padx=12);cancel.focus_set()
        tk.Button(row,text="Approve this exact operation",command=approve).pack(side="right",padx=12)
        root.after(45000,root.destroy)
        root.mainloop()
    finally:
        try:root.destroy()
        except tk.TclError:pass
    require(accepted,"APPROVAL_REQUIRED","Owner declined or review expired")

def execute(c,p):
    op=c.r["operation"]
    vu(c,p,8,False)
    if op=="space.owner.children":
        s=load_space(c,p.get("storage_id"))
        require(s.get("owner_reviewed") is True,"ACCESS_DENIED","Not an Owner-reviewed registration")
        return G2_T008.AE(c,p,owner_tree=True)
    if op=="space.owner.mount":
        require(set(p)=={"storage_id","source","format","mode","expected_kind"} or
                set(p)=={"storage_id","source","format","mode"},"INVALID_REQUEST","Exact local registration required")
        require(p["format"]=="builtin-local@1.0.0" and p["mode"]=="read-only","ACCESS_DENIED","Local read-only registration required")
        from .runtime import valid_id
        valid_id(p["storage_id"])
        source,kind,identity=local_source(p["source"])
        require(p.get("expected_kind",kind)==kind,"INVALID_SOURCE","Source kind differs")
        confirm("Cluster Memory — Owner mount",f"Register {kind}:\n{source}\n\nID: {p['storage_id']}\nRead-only scope includes files below a folder. Existing Agent session permissions do not change.")
        require(local_source(p["source"])==(source,kind,identity),"REVISION_CHANGED","Source changed during review")
        vu(c,p,8,False)
        with c.db:
            c.db.execute("BEGIN IMMEDIATE")
            f=dict(id="builtin-local",version="1.0.0",schema_version=1,adapter="local",layout="raw",operations=["read"])
            c.db.execute("INSERT OR IGNORE INTO formats VALUES(?,?,?)",(f["id"],f["version"],json.dumps(f)))
            s=G2_T001.AE(c,p)
            s.update(source=str(source),expected_kind=kind,owner_reviewed=True,
                     info=dict(kind=kind,size=source.stat().st_size if kind=="file" else None))
            result=G2_T003.AE(c,s)
            vu(c,p,8,False)
            c.log("USER_OPERATION","OWNER_STORAGE",phase="COMMIT",status="success",operation=op)
        return result
    require(op=="space.owner.unmount" and set(p)=={"entries"},"INVALID_REQUEST","Exact selected registrations required")
    entries=p["entries"]
    require(type(entries) is list and 1<=len(entries)<=64,"INVALID_REQUEST","Invalid selection")
    import hashlib
    rows=[];seen=set()
    for e in entries:
        require(type(e) is dict and set(e)=={"storage_id","snapshot"},"INVALID_REQUEST","Invalid selector")
        s=load_space(c,e["storage_id"])
        require(s["adapter"]=="local" and s["storage_id"] not in seen and
                hashlib.sha256(canonical(s)).hexdigest()==e["snapshot"],"VERSION_CONFLICT","Registration changed")
        seen.add(s["storage_id"]);rows.append(s)
    confirm("Cluster Memory — Owner unmount","Remove the following registrations (source files are not deleted):\n\n"+
            "\n".join(s["storage_id"]+" : "+s["source"] for s in rows))
    vu(c,p,8,False)
    with c.db:
        c.db.execute("BEGIN IMMEDIATE")
        result=G2_T006.AE(c,p)
        vu(c,p,8,False)
        c.log("USER_OPERATION","OWNER_STORAGE",phase="COMMIT",status="success",operation=op)
    return result
