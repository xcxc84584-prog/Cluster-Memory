"""Curated, non-executing help text. No secret values or inferred permission grants."""
from common import require
ERRORS={
"COMMAND_REVISION_NOT_FOUND":("Revision not observed on this installation","cm help history COMMAND"),
"COMMAND_VERSION_MISMATCH":("Stored command fingerprint differs from current descriptor","cm help describe COMMAND; cm help diff COMMAND --from REV"),
"COMPONENT_NOT_FOUND":("Component not registered","cm help capabilities"),
"ERROR_CODE_NOT_DOCUMENTED":("Error code not yet curated","Preserve original code; inspect installed release documentation"),
"INVALID_MAC":("Request authentication failed","Check authorized session and request integrity"),
"INVALID_SIGNATURE":("Environment proof failed","Ask owner to inspect calibration; do not bypass"),
"ENVIRONMENT_REVOKED":("Environment authority revoked","Ask owner; do not re-enroll automatically"),
"CLOCK_ROLLBACK":("Authority clock moved backwards","Inspect system clock and authority state"),
"PERMIT_EXPIRED":("Operation permit expired","Inspect operation outcome; do not blindly replay"),
"DELIVERY_CONFLICT":("Delivery ID already bound to another request or pool","Inspect prior receipt; use unique ID only for new work"),
"DELIVERY_NOT_FOUND":("Delivery not visible in current scope","Check session and delivery ID"),
"DELIVERY_NOT_READY":("Delivery not received or expired","Check due time and session; ACK only after receipt"),
"PROTOCOL_ERROR":("Linker contract or trace mismatch","Stop; inspect component versions and prior outcome"),
"INVALID_CONFIG":("Installed configuration invalid","cm help doctor; inspect owner configuration"),
"UNSUPPORTED_PLATFORM":("Platform unsupported for route","cm help describe COMMAND"),
"OUTCOME_UNKNOWN":("Filesystem result not confirmed","Inspect the recovery directory and current revision; do not blindly replay"),
"VERSION_CONFLICT":("Expected content digest differs","Read the authorized current revision; replan before writing"),
"REVISION_CHANGED":("Source version or pinned digest changed","Inspect current source before creating a new request"),
"VERSION_MISMATCH":("Format or binding version changed","Inspect binding and command requirements"),
"NO_FUNCTION":("Required explicit F binding absent","Inspect cm f binding list; owner may bind an approved function"),
"COMMAND_REMOVED":("Command no longer exists in observed parser","cm help history COMMAND"),
"COMMAND_NOT_FOUND":("Command is absent from catalog","cm help list --prefix PREFIX"),
"CLI_UNKNOWN_COMMAND":("Unknown subcommand","cm help list"),
"CLI_REQUIRED_ARGUMENT":("Required argument missing","cm help describe COMMAND"),
"CLI_UNKNOWN_ARGUMENT":("Option not recognized","cm help describe COMMAND"),
"CLI_INVALID_CHOICE":("Value not in accepted choices","cm help describe COMMAND"),
"CLI_ARGUMENT_CONFLICT":("Mutually exclusive arguments supplied","cm help describe COMMAND"),
"CLI_INVALID_ARGUMENT":("Argument cannot be parsed","cm help describe COMMAND"),
"CLI_INVALID_COMMAND_PATH":("Command path malformed","cm help list"),
"CATALOG_INVALID":("Metadata and parser contract invalid","Check installed component versions; do not invoke guessed routes"),
"CATALOG_UNAVAILABLE":("Published metadata missing","Check plugin installation; preserve existing state"),
"ACCESS_DENIED":("VU denied permission or scope","cm auth status; ask owner for required authorization"),
"AUTH_REQUIRED":("Signed session required","cm auth status; owner enrollment if needed"),
"SESSION_DORMANT":("Activity certificate idle deadline passed","cm auth open after authorized environment proof"),
"SESSION_EXPIRED":("Session expired","cm auth open after authorized environment proof"),
"SESSION_REVOKED":("Authority revoked session","Ask owner; do not automatically re-enroll"),
"SESSION_BUDGET_EXHAUSTED":("Admission budget exhausted","Ask owner or explicitly open authorized session"),
"REPLAY_DENIED":("Duplicate request","Inspect previous outcome; do not blindly replay"),
"POLICY_CHANGED":("Authority policy version changed","cm auth status; ask owner"),
"FEATURE_DISABLED":("Owner has not enabled this route","cm help describe COMMAND; ask owner"),
"NOT_INITIALIZED":("Local state not initialized","cm help describe init; initialize only an authorized new state"),
"ALREADY_INITIALIZED":("Existing state must be preserved","cm auth status"),
"NATIVE_UNAVAILABLE":("Required native engine unavailable","cm help doctor; inspect component build instructions"),
"RESOURCE_LIMIT":("Resource or queue limit exceeded","Use bounded requests; inspect command contract"),
"UNSUPPORTED_TRANSPORT":("Command requires a different transport","cm help describe COMMAND"),
"RUNTIME_BUSY":("Runtime is busy","cm runtime status; no automatic replay"),
"DELIVERY_CORRUPT":("Stored delivery failed integrity validation","Preserve evidence; do not ACK or retry blindly"),
"LINKER_UNAVAILABLE":("Local Linker request failed","cm help doctor; check runtime and prior outcome"),
}
EXAMPLES={"c calculate":["cm c calculate --id demo --format builtin-local@1.0.0 --coordinate-version unicode-codepoint/1 --address 0"],"c reverse":["cm c reverse --id demo --format builtin-local@1.0.0 --coordinate-version unicode-codepoint/1 --binding-token TOKEN --coordinate JSON"],"a normalize":["cm a normalize --file REQUEST.json"],"a prepare":["cm a prepare --operation READ --operation-id ID --target JSON"],"init":["cm init --root PATH --diagnostic-read --activity-certificates --maintenance"],
"g space mount":["cm g space mount --id demo --source PATH"],
"g native read":["cm g native read --id demo --length 128"],
"g native revision":["cm g native revision --id demo --resource notes.txt"],
"g native range":["cm g native range --id demo --resource notes.txt --expected-revision V --expected-sha256 SHA256 --offset 0 --length 1"],
"g native create":["cm g native create --id demo --resource new.txt --stdin"],
"g native replace":["cm g native replace --id demo --resource notes.txt --expected-sha256 SHA256 --stdin"],
"g native patch":["cm g native patch --id demo --resource notes.txt --expected-sha256 SHA256 --expected-revision V --offset 0 --length 1 --stdin"],
"g native delete":["cm g native delete --id demo --resource notes.txt --expected-sha256 SHA256"],
"g dfcs poll":["cm g dfcs poll --mode UD --limit 4"],
"g dfcs ack":["cm g dfcs ack --delivery-id ID"],
"log":["cm log --plugin G --event ERROR","cm log --stats --bucket-seconds 60"],
"config set":["cm config set maintenance_batch 64"],
"maintenance serve":["cm maintenance serve"],
"d list query":["cm d list query --help"],
"e list query":["cm e list query --help"],
"d list retrieve":["cm d list retrieve --help"],
"e list retrieve":["cm e list retrieve --help"],
"d list reindex":["cm d list reindex --help"],
"e list reindex":["cm e list reindex --help"],
"help describe":["cm help describe g native read"]}
def explain(code):
    require(type(code) is str and len(code)<=80,"INVALID_ARGUMENT","Error code required")
    from linker.error_contract import describe,REGISTRY
    require(code in ERRORS or code in REGISTRY,"ERROR_CODE_NOT_DOCUMENTED","No curated explanation; preserve original error and inspect command")
    d=describe(code);a,b=ERRORS.get(code,(d["reason"],d["remediation"]))
    return dict(d,meaning=a,guidance=b,auto_execute=False)
def index_example(cmd):
    if not cmd.startswith(("d index ","e index ")):return None
    plugin,_,op=cmd.split();ref={"id":"topic","revision":1}
    a={"S":"demo","F":"text","L":1,"W":1,"V":"0"*64}
    span={"kind":"coordinate_range","start":a,"end":dict(a,W=5)}
    data=[{"id":"text","element":span}]
    body={"declaration":ref,"data":data} if plugin=="d" else {"key":span,"data":data,"describe":[{"target":"text","declaration":ref}]}
    query={"declaration":ref,"after":"","limit":4} if plugin=="d" else {"key":span,"mode":"EXACT","after":"","limit":4}
    return {"declare":{"operation_id":"declare-01","id":"topic","name":"Topic","description":"Example topic"},
        "revise":{"operation_id":"revise-01","id":"topic","expected_revision":1,"description":"Updated topic"},
        "retire":{"operation_id":"retire-01","id":"topic","expected_revision":1},
        "declarations":{"after":"","limit":4},"put":{"operation_id":"put-01","id":"entry","body":body},
        "update":{"operation_id":"update-01","id":"entry","expected_generation":1,"body":body},
        "delete":{"operation_id":"delete-01","id":"entry","expected_generation":1},"get":{"id":"entry"},
        "query":query,"retrieve":query}.get(op)
def examples(d):
    cmd=d["command"];example=index_example(cmd)
    out={"command":cmd,"revision":d["revision"],"examples":EXAMPLES.get(cmd,[]),
        "syntax":"cm "+cmd+" --help","auto_execute":False,"note":"Examples require authorized state; absence of example is not a runnable recipe"}
    if example is not None:
        out.update(examples=["cm "+cmd+" --file REQUEST.json"],request_example=example,
            note="Illustrative JSON; replace resource, revision, IDs and generations with observed authorized values. Never execute blindly.")
    return out

def errors(p):
    import re
    from .registry import limit
    prefix,after=p.get("prefix",""),p.get("after","")
    require(all(type(x) is str and re.fullmatch("[A-Z0-9_]{0,80}",x) for x in (prefix,after)),
            "INVALID_ARGUMENT","Error prefix and cursor must be uppercase identifiers")
    from linker.error_contract import REGISTRY
    all_codes=set(ERRORS)|set(REGISTRY)
    n=limit(p.get("limit",50));keys=sorted(k for k in all_codes if k.startswith(prefix) and k>after)
    return dict(errors=[explain(k) for k in keys[:n]],next_after=keys[n-1] if len(keys)>n else None,
        curated_count=len(all_codes),coverage="curated_not_exhaustive")
