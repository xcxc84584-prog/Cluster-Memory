"""Read-only lifecycle comparisons. Advisory compatibility, never executes."""
import json,re
from common import require,Fault
from . import registry as reg

def revision(c,path,n):
    reg.valid_path(path)
    require(type(n) is int and 1<=n<2**63,"INVALID_ARGUMENT","Revision must be positive")
    row=c.execute("SELECT event,digest,body FROM command_history WHERE path=? AND rev=?",(path,n)).fetchone()
    require(row,"COMMAND_REVISION_NOT_FOUND","Requested revision not observed locally")
    return dict(revision=n,event=row[0],fingerprint=row[1],descriptor=json.loads(row[2]))

def diff(c,p):
    path=reg.valid_path(p["command"])
    before=revision(c,path,p["from_revision"])
    n=p.get("to_revision")
    if n is None:
        row=c.execute("SELECT rev FROM command_head WHERE path=?",(path,)).fetchone()
        require(row,"COMMAND_NOT_FOUND","Unknown command");n=row[0]
    after=revision(c,path,n)
    a,b=before["descriptor"],after["descriptor"]
    aa={x["name"]:x for x in a["arguments"]};bb={x["name"]:x for x in b["arguments"]}
    added=sorted(bb.keys()-aa.keys());removed=sorted(aa.keys()-bb.keys())
    changed=[dict(name=k,before=aa[k],after=bb[k]) for k in sorted(aa.keys()&bb.keys()) if aa[k]!=bb[k]]
    fields=[dict(field=k,before=a.get(k),after=b.get(k)) for k in sorted(set(a)|set(b)) if k!="arguments" and a.get(k)!=b.get(k)]
    return dict(command=path,from_revision=before["revision"],to_revision=after["revision"],
        from_event=before["event"],to_event=after["event"],added_arguments=[bb[k] for k in added],
        removed_arguments=[aa[k] for k in removed],changed_arguments=changed,changed_fields=fields,
        compatibility="REVIEW_REQUIRED" if added or removed or changed or fields or before["event"]=="REMOVED" or after["event"]=="REMOVED" else "IDENTICAL_DESCRIPTOR",
        auto_execute=False)

def check(c,p):
    fingerprint=p["fingerprint"]
    require(type(fingerprint) is str and re.fullmatch("[0-9a-f]{64}",fingerprint),
            "INVALID_ARGUMENT","Expected lowercase SHA-256 fingerprint")
    d=reg.describe(c,p["command"])
    require(d["fingerprint"]==fingerprint,"COMMAND_VERSION_MISMATCH","Command specification changed; inspect cm help describe and diff")
    return dict(command=d["command"],revision=d["revision"],fingerprint=fingerprint,
        state="MATCH",authorization_granted=False,execution_guard=False)

def resolve(c,p):
    path=reg.valid_path(p["command"])
    row=c.execute("SELECT new_path,note FROM command_replacement WHERE old_path=?",(path,)).fetchone()
    if row:
        target=reg.describe(c,row[0])
        return dict(command=path,state="REPLACED",replacement=target["command"],replacement_revision=target["revision"],note=row[1],auto_execute=False)
    head=c.execute("SELECT state,rev FROM command_head WHERE path=?",(path,)).fetchone()
    require(head,"COMMAND_NOT_FOUND","No observed path or published replacement")
    return dict(command=path,state=head[0],revision=head[1],replacement=None,auto_execute=False)

def snapshot(c):
    row=c.execute("SELECT fingerprint,body FROM catalog_snapshot WHERE id=1").fetchone()
    require(row,"CATALOG_UNAVAILABLE","Catalog not observed")
    body=json.loads(row[1])
    # Compact portable snapshot summary; no local state or secrets.
    return dict(schema=body["schema"],fingerprint=row[0],components=body.get("components",[]),
        commands=[dict(command=x["command"],fingerprint=__import__("hashlib").sha256(__import__("security_wire").canonical(x)).hexdigest()) for x in body["commands"]],
        replacements=body.get("replacements",[]),signature_status="UNSIGNED",authorization_granted=False)
