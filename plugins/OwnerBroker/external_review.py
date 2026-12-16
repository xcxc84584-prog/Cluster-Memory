"""Local graphical owner review. No web listener or Agent CLI policy command.

Requires Tk (bundled in the new Windows preview candidate).
This process is trusted-local, not an independent OS principal.
"""
import hashlib
import json
import os,sys,datetime
from pathlib import Path
from common import call,require,Fault
from security_wire import canonical
from linker.external_policy_wire import rules as external_rules
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask
from plugins.OwnerBroker.tasks.OB_T002 import ReadReview

SCHEMA="cm-external-policy-proposal/1"

def parse(text):
    require(type(text) is str and len(text.encode("utf-8"))<=32768,"RESOURCE_LIMIT","Proposal too large")
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,"INVALID_REQUEST","Duplicate proposal field")
            out[k]=v
        return out
    return json.loads(text,object_pairs_hook=unique)

def prepare_patch(proposal,descriptor,current):
    require(type(proposal) is dict and set(proposal)=={"schema","owner_review_state","expected_policy_version","patches"},
            "INVALID_REQUEST","Exact proposal fields required")
    require(proposal["schema"]==SCHEMA and descriptor["enabled"],"FEATURE_DISABLED","Owner authority unavailable")
    require(proposal["owner_review_state"]==hashlib.sha256(descriptor["state_id"].encode("ascii")).hexdigest(),
            "ACCESS_DENIED","Proposal refers to a different state")
    require(type(proposal["expected_policy_version"]) is int and proposal["expected_policy_version"]==descriptor["policy_version"]
            ==current["policy_version"] and current["state_id"]==descriptor["state_id"],"POLICY_CHANGED","Refresh the permission tree")
    entries=proposal["patches"]
    require(type(entries) is list and 1<=len(entries)<=64,"INVALID_REQUEST","Select 1 to 64 resources")
    rows={x["path"]:dict(x) for x in current.get("external_rules") or []}
    seen=set()
    for item in entries:
        require(type(item) is dict and set(item)=={"path","kind","permission"},"INVALID_REQUEST","Exact resource patch fields required")
        # Validate even removals. Never normalize an unreviewed alias into a grant.
        checked=external_rules([dict(item,permission=item["permission"] if item["permission"] is not None else "0000_auto")])[0]
        path=checked["path"]
        require(path not in seen,"POLICY_CONFLICT","Duplicate path in proposal")
        seen.add(path)
        if item["permission"] is None:
            require(path in rows,"INVALID_SOURCE","Only an existing explicit policy may be removed")
            rows.pop(path,None)
        else:
            require(str(Path(path).resolve(strict=True))==path,"INVALID_SOURCE","Use the canonical current resource path")
            rows[path]=checked
    return dict(expected_policy_version=descriptor["policy_version"],rules=current["rules"],
                external_rules=external_rules(list(rows.values())))

def inspect(reader,key,descriptor):
    body=dict(contract="b-owner-policy/1",action="inspect",state_id=descriptor["state_id"],
              expected_policy_version=descriptor["policy_version"])
    return reader("B","ui.inspect",dict(body,signature=key.sign(canonical(body)).hex()))

def load_key(filedialog):
    name=filedialog.askopenfilename(title="Select separate raw Ed25519 Owner private key (32 bytes)")
    if not name:return None
    with Path(name).open("rb") as f:raw=f.read(33)
    require(len(raw)==32,"INVALID_ARGUMENT","Expected 32-byte raw Owner key")
    return Ed25519PrivateKey.from_private_bytes(raw)

def read_reviews(parent):
    import tkinter as tk
    from tkinter import filedialog,messagebox
    window=tk.Toplevel(parent);window.title("Cluster Memory — One-time read reviews")
    window.geometry("840x700")
    state=tk.StringVar(value="Load the Owner key and refresh pending requests.")
    tk.Label(window,textvariable=state,wraplength=780,justify="left").pack(anchor="w",padx=10,pady=6)
    listing=tk.Listbox(window,height=7,exportselection=False);listing.pack(fill="x",padx=10)
    body=tk.Text(window,wrap="word",state="disabled");body.pack(fill="both",expand=True,padx=10,pady=6)
    host=None;items=[]
    def select():
        ids=listing.curselection()
        return items[ids[0]] if len(ids)==1 and ids[0]<len(items) else None
    def paint(_=None):
        item=select()
        body.configure(state="normal");body.delete("1.0","end")
        if item:body.insert("1.0",json.dumps(item,ensure_ascii=True,indent=2))
        body.configure(state="disabled")
        for b in (yes,no):b.configure(state="normal" if item else "disabled")
    def refresh():
        nonlocal host,items
        items=[];listing.delete(0,"end");paint()
        try:
            if host is None:
                key=load_key(filedialog)
                if key is None:return
                host=ReadReview(call,key)
            items=host.list()
            for row in items:
                request=row["request"]
                expiry=datetime.datetime.fromtimestamp(row["expires"]).isoformat(timespec="seconds")
                listing.insert("end",row["review_id"]+" · "+str(request["length"])+" bytes · "+expiry)
            state.set(str(len(items))+" pending. Select one to review its exact path, session, range and metadata.")
        except Exception as exc:
            host=None;state.set("Cannot load reviews: "+getattr(exc,"code",type(exc).__name__))
    def decide(decision):
        item=select()
        if not item or host is None:return
        def confirm():
            return messagebox.askyesno("Owner read decision",decision.upper()+" this exact reviewed request? Approval allows one identical immediate read in the same session only.",parent=window)
        try:
            result=host.AE(item["review_id"],item["digest"],decision,confirm)
            refresh();state.set("Review "+result["state"]+". Agent must retry the identical DD read before expiry. No policy or session change.")
        except Exception as exc:
            refresh();state.set("Decision not confirmed: "+getattr(exc,"code",type(exc).__name__))
    listing.bind("<<ListboxSelect>>",paint)
    buttons=tk.Frame(window);buttons.pack(fill="x",padx=10,pady=10)
    tk.Button(buttons,text="Refresh pending",command=refresh).pack(side="left")
    no=tk.Button(buttons,text="Deny selected",command=lambda:decide("deny"),state="disabled");no.pack(side="right")
    yes=tk.Button(buttons,text="Approve selected once",command=lambda:decide("approve"),state="disabled");yes.pack(side="right")
    refresh()

def main():
    # For the extracted Windows candidate, pin the bundled Tcl/Tk library paths.
    tcl=Path(sys.base_prefix)/"tcl"
    if (tcl/"tcl8.6"/"init.tcl").is_file() and (tcl/"tk8.6"/"tk.tcl").is_file():
        os.environ["TCL_LIBRARY"]=str(tcl/"tcl8.6")
        os.environ["TK_LIBRARY"]=str(tcl/"tk8.6")
    import tkinter as tk
    from tkinter import filedialog,messagebox
    window=tk.Tk()
    window.title("Cluster Memory — Owner Policy Review (trusted local)")
    window.geometry("820x700")
    tk.Label(window,text="Paste the proposal from Permission Manager. This is not an Agent authorization prompt.").pack(anchor="w",padx=10,pady=6)
    input_box=tk.Text(window,height=9,wrap="word")
    input_box.pack(fill="both",padx=10)
    state=tk.StringVar(value="Select a provisioned Owner key to review; no change has been made.")
    tk.Label(window,textvariable=state,wraplength=760,justify="left").pack(anchor="w",padx=10,pady=5)
    frame=tk.Frame(window);frame.pack(fill="both",expand=True,padx=10)
    review=tk.Text(frame,wrap="none",state="disabled")
    y=tk.Scrollbar(frame,command=review.yview);x=tk.Scrollbar(window,orient="horizontal",command=review.xview)
    review.configure(yscrollcommand=y.set,xscrollcommand=x.set)
    y.pack(side="right",fill="y");review.pack(side="left",fill="both",expand=True);x.pack(fill="x",padx=10)
    pending=None
    def clear():
        nonlocal pending
        if pending:pending[0].revoke_pending()
        pending=None
        approve.configure(state="disabled")
    def prepare():
        nonlocal pending
        clear()
        try:
            key=load_key(filedialog)
            if key is None:return
            # The only confirmation input is this host's own UI action.
            accepted=[False]
            broker=ApprovalTask(call,key,lambda _:accepted[0] is True)
            descriptor=broker.VU()
            current=inspect(call,key,descriptor)
            draft=prepare_patch(parse(input_box.get("1.0","end-1c")),descriptor,current)
            ticket=broker.prepare(draft)
            doc=dict(state=descriptor["state_id"],previous_external_rules=current.get("external_rules"),
                     replacement=ticket["replacement"],digest=ticket["digest"],
                     warning="Enabling policy denies uncovered resources. R_allow is one-time DD only; W/D auto and agent authorize bounded external writeback, D moves files to recovery. Agent mode requires verified creation provenance. A signed D rule enables D only for the external delete route, not managed CRUD. Existing sessions become stale.")
            review.configure(state="normal");review.delete("1.0","end");review.insert("1.0",json.dumps(doc,ensure_ascii=True,indent=2));review.configure(state="disabled")
            pending=(broker,ticket,accepted)
            approve.configure(state="normal")
            state.set("Review every path and the full replacement. Approval expires after 120 seconds.")
        except Exception as exc:
            clear();state.set("Review rejected: "+getattr(exc,"code",type(exc).__name__))
    def commit():
        nonlocal pending
        if not pending:return
        broker,ticket,accepted=pending
        if not messagebox.askyesno("Approve signed policy", "Apply the entire reviewed replacement? All prior Agent sessions become stale.",parent=window):return
        pending=None;approve.configure(state="disabled")
        accepted[0]=True
        try:
            result=broker.AE(ticket["request_id"],ticket["digest"])
            state.set("Policy committed at version "+str(result["policy_version"])+". Reopen the Agent session and restart the supervisor.")
        except Exception as exc:
            state.set("Commit not confirmed: "+getattr(exc,"code",type(exc).__name__)+". Inspect current policy before preparing again.")
        finally:accepted[0]=False;broker.revoke_pending()
    def retrieval_setup():
        try:
            result=call("MainCore","owner.retrieval.enable",{})
            state.set("Local retrieval features enabled. Reopen the previously authorized Agent Session and restart CM UI.")
        except Exception as exc:
            state.set("Retrieval setup not confirmed: "+getattr(exc,"code",type(exc).__name__))
    tk.Button(window,text="Enable local retrieval features (native Owner review)",command=retrieval_setup).pack(anchor="w",padx=10,pady=4)
    buttons=tk.Frame(window);buttons.pack(fill="x",padx=10,pady=10)
    tk.Button(buttons,text="Review proposal",command=prepare).pack(side="left")
    tk.Button(buttons,text="Pending read approvals",command=lambda:read_reviews(window)).pack(side="left")
    approve=tk.Button(buttons,text="Approve reviewed replacement",command=commit,state="disabled")
    approve.pack(side="right")
    tk.Button(buttons,text="Cancel review",command=clear).pack(side="right")
    window.protocol("WM_DELETE_WINDOW",lambda:(clear(),window.destroy()))
    window.mainloop()

if __name__=="__main__":main()

