"""Curated, non-executing help text. No secret values or inferred permission grants."""
from common import require
ERRORS={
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
EXAMPLES={"init":["cm init --root PATH --diagnostic-read --activity-certificates --maintenance"],
"g space mount":["cm g space mount --id demo --source PATH"],
"g native read":["cm g native read --id demo --length 128"],
"g dfcs poll":["cm g dfcs poll --mode UD --limit 4"],
"g dfcs ack":["cm g dfcs ack --delivery-id ID"],
"log":["cm log --plugin G --event ERROR","cm log --stats --bucket-seconds 60"],
"config set":["cm config set maintenance_batch 64"],
"maintenance serve":["cm maintenance serve"],
"help describe":["cm help describe g native read"]}
def explain(code):
    require(type(code) is str and len(code)<=80,"INVALID_ARGUMENT","Error code required")
    require(code in ERRORS,"ERROR_CODE_NOT_DOCUMENTED","No curated explanation; preserve original error and inspect command")
    a,b=ERRORS[code];return {"code":code,"meaning":a,"guidance":b,"auto_execute":False}
def examples(d):
    cmd=d["command"];return {"command":cmd,"revision":d["revision"],"examples":EXAMPLES.get(cmd,[]),
        "syntax":"cm "+cmd+" --help","auto_execute":False,"note":"Examples require authorized state; absence of example is not a runnable recipe"}
