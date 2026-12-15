"""Public error/1 descriptor, advisory HTTP equivalents for local CLI.
Never includes payloads, auth material, path values or exception stack traces.
"""
import re
SCHEMA="cluster-error/1"
# status, reason (first principle), remediation
REGISTRY={
"AUDIT_UNAVAILABLE":(503,"The required durable event record could not be saved.","Check MainCore audit storage; do not start a mutation until audit is available."),
"INVALID_LOCATION_CODE":(400,"The command requires an explicit two-bit location convention.","Inspect the command contract and select a valid location code."),
"UNSUPPORTED_OPERATION":(400,"The operation is not registered for this route.","Inspect cm help describe COMMAND; do not invent a route."),
"APPROVAL_REQUIRED":(403,"The owner rule requires explicit human approval before the operation may proceed.","For a supported external DD read, ask the owner to review its pending request and retry the identical command once approved. Other approval routes may remain unavailable; do not bypass approval."),
"INVALID_PERMISSION":(400,"The permission expression is invalid.","Use the documented four-bit RWXD owner mode."),
"POLICY_CONFLICT":(409,"Owner policy rules conflict or repeat a selector.","Review the exact route and permission modes in the owner UI."),
"COORDINATE_OUT_OF_RANGE":(400,"The line or word is outside the current coordinate convention or resource.","Check S,F,L,W,V and calculate a fresh point against the authorized resource."),
"ADDRESS_OUT_OF_RANGE":(400,"The requested byte address is outside the supported resource range.","Inspect resource size and select an existing byte address."),
"ADDRESS_NOT_ALIGNED":(400,"The byte address is not the start of a word or encoded character.","Use an address aligned to the bound coordinate function."),
"REVERSE_UNSUPPORTED":(400,"The current function does not support reverse conversion.","Inspect the bound function and use an owner-approved reversible binding."),
"UNSUPPORTED_PLATFORM":(501,"The installed runtime does not implement this operation on this platform.","Inspect cm help describe COMMAND and use a supported environment."),
"SEGMENT_NOT_AUTHORIZED":(403,"The resolved origin interval or revision-bound insertion gap is not covered by the owner segment policy.","Ask the owner to review the exact managed resource, origin interval and current revision; do not bypass the resource permission."),
"VERSION_CONFLICT":(409,"The current managed version or policy generation differs from the expected value.","Inspect the current resource version and rebuild the request; never overwrite a newer version blindly."),
"INSTANCE_NOT_FOUND":(404,"The active index instance is missing in this environment.","Inspect the private index ID and create a new instance if appropriate."),
"INSTANCE_CONFLICT":(409,"The instance ID is already used or tombstoned.","Use a new ID or update the active generation."),
"DECLARATION_CONFLICT":(409,"A declaration with this ID or name already exists.","Inspect declarations and revise the current version if needed."),
"REVISION_CONFLICT":(409,"The declaration head differs from the expected revision.","Inspect the current declaration head and reconstruct the request."),
"UNSUPPORTED_TARGET":(400,"The selected target is not supported by the current operation or binding.","Inspect the target contract and choose an explicitly supported range or resource."),
"PERMIT_EXPIRED":(401,"The operation exceeded its authorized lifetime before publication.","Inspect the prior outcome and obtain fresh authorized proof before a new request."),
"MAPPING_UNAVAILABLE":(404,"The required managed resource or version mapping is absent.","Check the authorized resource and current version; do not invent coordinates."),
"OPERATION_CONFLICT":(409,"The operation ID is already reserved or committed.","Inspect the previous outcome; do not reuse the ID blindly."),
"INVALID_MAC":(401,"The signed request fails its message authentication check.","Check the authorized session and request integrity; never bypass signature verification."),
"INVALID_SIGNATURE":(401,"The signature does not validate against the registered public key.","Ask the owner to verify the registered key and signed request."),
"ENVIRONMENT_REVOKED":(401,"The registered environment has been revoked.","Ask the owner to review the environment; do not automatically re-enroll."),
"INVALID_CONFIG":(400,"The installed configuration is inconsistent with the operation requirements.","Inspect cm help doctor and ask the owner to review configuration."),
"ACCESS_DENIED":(403,"The requested action is outside the effective permission or resource scope.","Check the session and resource permission; ask the owner for the minimum needed grant."),
"AUTH_REQUIRED":(401,"A protected action needs a valid authenticated session.","Check cm auth status; use owner-approved enrollment and session opening."),
"SESSION_EXPIRED":(401,"The session or request lease is no longer valid.","Check authority and prior outcome; explicitly open an authorized session."),
"SESSION_DORMANT":(401,"The activity certificate exceeded its idle limit.","Use an authorized new session; do not reuse an idle certificate."),
"SESSION_REVOKED":(401,"The authority revoked this session.","Ask the owner; do not automatically re-enroll."),
"SESSION_BUDGET_EXHAUSTED":(429,"The admission budget was consumed.","Check session status and obtain a new authorized session if allowed."),
"POLICY_CHANGED":(409,"The authority policy version differs from the request version.","Inspect current policy and command requirements before a new request."),
"REPLAY_DENIED":(409,"This request identifier was already accepted.","Check the prior outcome; do not blindly replay."),
"REVISION_CHANGED":(409,"The source content or identity differs from the observed version.","Re-read authorized metadata and reconstruct the operation against the current version."),
"VERSION_MISMATCH":(409,"The expected version or format binding differs from the current one.","Inspect current source and binding; re-plan against the current version."),
"GENERATION_CONFLICT":(409,"Another operation changed the generation used by this request.","Read the latest authorized generation and resolve the conflict."),
"HASH_MISMATCH":(409,"The supplied digest does not match the validated bytes.","Verify the source and digest; do not bypass integrity checks."),
"INTEGRITY_ERROR":(409,"The returned bytes fail the expected integrity check.","Preserve evidence and inspect source integrity."),
"DECLARATION_INACTIVE":(409,"A referenced declaration is missing or no longer active.","Inspect the authorized declaration registry; do not create a grant from file content."),
"SPACE_NOT_FOUND":(404,"The requested storage identifier is not mounted in the current registry.","Inspect cm g space list; mount an authorized source if needed."),
"NO_FUNCTION":(409,"The requested format has no applicable explicit function binding.","Inspect cm f binding list; bind an approved function if authorized."),
"OUT_OF_BOUNDS":(400,"The requested range lies outside the allowed bounds.","Inspect size and coordinate convention; correct the range."),
"INVALID_REQUEST":(400,"The input does not satisfy the operation contract.","Use cm help describe COMMAND and correct the input."),
"INVALID_ARGUMENT":(400,"An argument fails its type, range or format requirement.","Use cm help describe COMMAND and correct the argument."),
"CLI_REQUIRED_ARGUMENT":(400,"A required CLI argument is absent.","Use cm help describe COMMAND or COMMAND --help."),
"CLI_UNKNOWN_ARGUMENT":(400,"An argument is not defined by the current parser.","Inspect the current command descriptor."),
"CLI_UNKNOWN_COMMAND":(404,"The current CLI has no matching command path.","Use cm help list and cm help resolve COMMAND."),
"COMMAND_REMOVED":(410,"The command is no longer active in this installed catalog.","Use cm help history or cm help resolve; never automatically rewrite and execute."),
"COMMAND_VERSION_MISMATCH":(409,"The expected descriptor fingerprint differs from the current command.","Use cm help describe and cm help diff before constructing a new request."),
"RESOURCE_LIMIT":(429,"The requested operation exceeds a configured resource bound.","Use a bounded request or a supported streaming route."),
"FEATURE_DISABLED":(403,"The owner has not enabled this operation.","Ask the owner to review feature policy."),
"NOT_INITIALIZED":(409,"Required local state has not been initialized or provisioned.","Inspect cm help doctor; initialize only a new authorized state."),
"LINKER_UNAVAILABLE":(503,"The local Linker could not complete the exchange.","Inspect runtime status and prior outcome before retrying."),
"PLUGIN_UNAVAILABLE":(503,"The target plugin could not return a valid response.","Inspect installation and prior outcome; avoid automatic replay."),
"PROTOCOL_ERROR":(502,"The response does not match the expected wire contract or request identity.","Inspect component versions and the trace; stop automatic execution."),
"INTERNAL_ERROR":(500,"The operation failed unexpectedly; the exact cause is not established.","Inspect the trace in authorized logs; preserve evidence and avoid blind replay."),
}
def identifier(v,default):
    return v if type(v) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",v) else default
def describe(code):
    code=identifier(code,"INTERNAL_ERROR")
    status,reason,fix=REGISTRY.get(code,(None,"No curated explanation is registered for this error.","Preserve the original error code and trace; inspect component documentation."))
    return dict(schema=SCHEMA,code=code,http_status=status,http_status_kind="advisory_equivalent" if status is not None else "unmapped",
                reason=reason,remediation=fix,curated=code in REGISTRY)
def envelope(code,req=None):
    req=req or {};out=describe(code)
    out["location"]={"component":identifier(req.get("target"),"unknown"),"operation":identifier(req.get("operation"),"unknown"),
                     "precision":"route" if req.get("target") else "unknown"}
    out["request_id"]=identifier(req.get("request_id"),None)
    out["trace_id"]=identifier(req.get("trace_id"),None)
    return out
def at_fault(e,req,component,operation,task,phase,field=None):
    from common import Fault
    if e.detail is not None:return e
    d=envelope(e.code,req);loc=d["location"]
    loc.update(component=component,operation=operation,task=task,phase=phase,precision="task")
    if field is not None:loc.update(field=field,precision="field")
    return Fault(e.code,str(e),d)
def from_response(code,detail,req):
    # A local child may supply an origin route. Reconstruct all reason text
    # from our registry; do not trust arbitrary response text or extra fields.
    out=envelope(code,req)
    if type(detail) is dict and detail.get("schema")==SCHEMA and detail.get("code")==code and detail.get("trace_id")==req.get("trace_id"):
        loc=detail.get("location")
        if type(loc) is dict:
            out["location"]={"component":identifier(loc.get("component"),"unknown"),"operation":identifier(loc.get("operation"),"unknown"),
                "precision":"route"}
            for k in ("task","phase","field"):
                value=identifier(loc.get(k),None)
                if value is not None:out["location"][k]=value
            if "task" in out["location"]:out["location"]["precision"]="task"
            if "field" in out["location"]:out["location"]["precision"]="field"
        out["request_id"]=identifier(detail.get("request_id"),out["request_id"])
    return out
