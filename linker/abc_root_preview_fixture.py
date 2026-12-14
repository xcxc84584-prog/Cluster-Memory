"""Offline root-bound commit preview. Preview rolls back, no durable stage.
Only trusted fixture callers. Not a live MainCore commit authority.
"""
from common import require
from linker.abc_wire import exact
from linker.managed_wire import digest
from linker.abc_permit_fixture import issue,verify
from plugins.F.managed_publish_multi import plan as default_planner

class PreviewRollback(Exception):pass

def claims(principal,session,prepared,root_digest):
    p=prepared["plan"];e=p["edit"]
    return dict(purpose="root-preview/1",principal=principal,session=session,S=e["S"],F=e["F"],
                operation_id=e["operation_id"],plan_digest=digest(p),footprint_digest=digest(prepared["footprint"]),
                parent_permit_digest=digest(prepared["permit"]),root_digest=root_digest)

def multi(fn,prepared):
    if "ranges" in prepared["plan"]["edit"]:fn.supports_multi_delete=True
    return fn

def stage(store,key,principal,session,prepared,data,clock=None,planner=default_planner):
    result={}
    def capture(port,old,command,origin):
        out=planner(port,old,command,origin);result.update(out);return out
    def rollback(phase):
        if phase=="before_commit":raise PreviewRollback()
    try:
        store.guarded_commit(principal,session,prepared["plan"],prepared["footprint"],prepared["permit"],
                             data,multi(capture,prepared),clock,rollback)
    except PreviewRollback:pass
    else:require(False,"INTERNAL_ERROR","Preview did not roll back")
    exact(result,("root","index","size","leaves"))
    return dict(root=dict(result),token=issue(key,claims(principal,session,prepared,digest(result)),clock() if clock else None))

def commit(store,key,principal,session,prepared,staged,data,clock=None,hook=None,planner=default_planner):
    exact(staged,("root","token"));exact(staged["root"],("root","index","size","leaves"))
    expected=claims(principal,session,prepared,digest(staged["root"]))
    def check():verify(key,staged["token"],expected,clock() if clock else None)
    check()
    def bound(port,old,command,origin):
        out=planner(port,old,command,origin)
        require(digest(out)==expected["root_digest"],"STAGED_ROOT_MISMATCH","Root preview differs")
        return out
    def final(phase):
        if hook:hook(phase)
        if phase=="before_commit":check()
    return store.guarded_commit(principal,session,prepared["plan"],prepared["footprint"],prepared["permit"],
                                data,multi(bound,prepared),clock,final)
