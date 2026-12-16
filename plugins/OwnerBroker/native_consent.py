"""Bound native Owner consent for trusted-local desktop operations."""
import os,sys
from pathlib import Path
from common import Fault,require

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

