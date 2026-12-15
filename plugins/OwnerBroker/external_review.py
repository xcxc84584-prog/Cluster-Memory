"""Local graphical owner review. No web listener or Agent CLI policy command.

Development Python with Tk is required; the existing Portable excludes Tk.
This process is trusted-local, not an independent OS principal.
"""
import hashlib
import json
from pathlib import Path
from common import call,require,Fault
from security_wire import canonical
from linker.external_policy_wire import rules as external_rules
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask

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
        require(str(Path(path).resolve(strict=True))==path,"INVALID_SOURCE","Use the canonical current resource path")
        if item["permission"] is None:rows.pop(path,None)
        else:rows[path]=checked
    return dict(expected_policy_version=descriptor["policy_version"],rules=current["rules"],
                external_rules=external_rules(list(rows.values())))

def inspect(reader,key,descriptor):
    body=dict(contract="b-owner-policy/1",action="inspect",state_id=descriptor["state_id"],
              expected_policy_version=descriptor["policy_version"])
    return reader("B","ui.inspect",dict(body,signature=key.sign(canonical(body)).hex()))

def main():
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
            name=filedialog.askopenfilename(title="Select separate raw Ed25519 Owner private key (32 bytes)")
            if not name:return
            with Path(name).open("rb") as f:raw=f.read(33)
            require(len(raw)==32,"INVALID_ARGUMENT","Expected 32-byte raw Owner key")
            key=Ed25519PrivateKey.from_private_bytes(raw)
            del raw
            # The only confirmation input is this host's own UI action.
            accepted=[False]
            broker=ApprovalTask(call,key,lambda _:accepted[0] is True)
            descriptor=broker.VU()
            current=inspect(call,key,descriptor)
            draft=prepare_patch(parse(input_box.get("1.0","end-1c")),descriptor,current)
            ticket=broker.prepare(draft)
            doc=dict(state=descriptor["state_id"],previous_external_rules=current.get("external_rules"),
                     replacement=ticket["replacement"],digest=ticket["digest"],
                     warning="Enabling policy denies all uncovered external reads. Allow remains blocked without an approval issuer. Existing sessions become stale.")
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
    buttons=tk.Frame(window);buttons.pack(fill="x",padx=10,pady=10)
    tk.Button(buttons,text="Review proposal",command=prepare).pack(side="left")
    approve=tk.Button(buttons,text="Approve reviewed replacement",command=commit,state="disabled")
    approve.pack(side="right")
    tk.Button(buttons,text="Cancel review",command=clear).pack(side="right")
    window.protocol("WM_DELETE_WINDOW",lambda:(clear(),window.destroy()))
    window.mainloop()

if __name__=="__main__":main()
