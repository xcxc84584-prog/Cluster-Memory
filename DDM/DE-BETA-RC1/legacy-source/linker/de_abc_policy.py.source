"""Linker bridge to existing ABC policy/normalization Tasks.
No data authority is created here; MainCore provides authenticated policy context.
"""
import re,hashlib
from common import require
from security_wire import canonical
from linker.abc_wire import CONTRACT
from linker.de_metadata_wire import validate,PAGE_MAX
from plugins.A.tasks.A_T001 import execute as normalize
from plugins.B.tasks.B_T003 import execute as policy,REQUIRED
from plugins.B.tasks.B_T006 import configurable_agent_mask

ACTIONS={"create":"CREATE","list":"READ","revise":"UPDATE","deactivate":"DELETE"}

def command(p,request_id):
    action=p["action"];b=p["body"]
    if type(action) is str and action.startswith("instance."):
        from linker.de_instance_wire import validate as instance_validate
        need=instance_validate(p)
        if action in ("instance.query","instance.watch.scan"):
            raw=dict(contract_version=CONTRACT,operation_id=request_id,operation="READ",target=dict(kind="metadata_instance_query",plugin=p["plugin"],scope=p["scope"],query_digest=hashlib.sha256(canonical(b)).hexdigest()))
            require(REQUIRED["READ"]==need,"INVALID_CONFIG","Query mask differs from B")
            return normalize(raw)["command"]
        op={"instance.create":"CREATE","instance.get":"READ","instance.update":"UPDATE","instance.delete":"DELETE","instance.maintain":"UPDATE"}[action]
        target=dict(kind="metadata_instance",plugin=p["plugin"],scope=p["scope"],id=b["id"])
        if op in ("UPDATE","DELETE"):target["expected_generation"]=b["expected"]
        raw=dict(contract_version=CONTRACT,operation_id=b.get("operation_id",request_id),operation=op,target=target)
        if op in ("CREATE","UPDATE"):
            data=canonical(b);raw["data_ref"]=dict(id="instance-body",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="utf8")
        cmd=normalize(raw)["command"]
        require(REQUIRED[op]==need,"INVALID_CONFIG","Instance mask differs from B")
        return cmd
    need=validate(p)
    op=ACTIONS[action]
    target=dict(kind="metadata_declaration",plugin=p["plugin"],scope=p["scope"])
    if action=="list":
        target["limit"]=b.get("limit",PAGE_MAX)
        if b.get("after") is not None:target["after"]=b["after"]
    elif action=="deactivate":
        target.update(id=b["ref"]["id"],expected_revision=b["ref"]["revision"],state=b["state"])
    else:
        target["id"]=b["id"]
        if action=="revise":target["expected_revision"]=b["expected"]
    raw=dict(contract_version=CONTRACT,operation_id=b.get("operation_id",request_id),operation=op,target=target)
    if action in ("create","revise"):
        data=canonical(b)
        raw["data_ref"]=dict(id="declaration-body",bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),encoding="utf8")
    cmd=normalize(raw)["command"]
    require(REQUIRED[cmd["operation"]]==need,"INVALID_CONFIG","DE operation mask differs from B")
    return cmd

def authorize(permission,required,ceiling):
    # Never reinterpret a prior untyped scope grant as an auto permission.
    require(not (type(permission) is str and re.fullmatch("[01]{4}",permission)),
            "POLICY_MIGRATION_REQUIRED","Explicit standard permission mode required")
    if type(permission) is str and permission.endswith("_agent") and "+" not in permission:
        configurable_agent_mask(permission)
        # Scope policy alone proves neither Creator nor Origin; B_T006 cannot
        # evaluate a genuine APM interval until such evidence is available.
        require(False,"ACCESS_DENIED","APM origin evidence unavailable for declaration scope")
    result=policy(dict(general=permission,absolute_rules=[],location_code="11",
                       required_mask=f"{required:04b}",ceiling_mask=f"{ceiling:04b}"))
    require(result["decision"]=="ELIGIBLE",
            "APPROVAL_REQUIRED" if result["decision"]=="PENDING" else "ACCESS_DENIED",
            "B declaration permission decision")
    return result
