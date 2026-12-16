"""Read-only status projection. Never expose paths, identities or signing material."""
import json,hashlib
from security_wire import canonical
from pathlib import Path
import security_client
from common import Fault, require

ROOT = Path(__file__).resolve().parents[2]
COMPONENTS = "A B C D E F G RDS CLIHelp HTTPGateway UI".split()

def catalog():
    versions = {}
    for name in COMPONENTS:
        try:
            plugin = json.loads((ROOT/name/"Plugin.json").read_text("utf8"))
            if plugin["id"] == name:
                versions[name] = plugin["version"]
        except (OSError, ValueError, KeyError):
            continue
    return versions

class Scope:
    """Pin a single local agent at startup, never follow later enrollment changes."""
    def __init__(self, reader):
        self.reader = reader
        self.components = catalog()
        self.owner_policy = True
        try:
            self.agent = security_client.session()
        except Fault:
            self.agent = None

    def signed(self, target, operation, payload, trace):
        require(self.agent is not None, "AUTH_REQUIRED", "No active agent")
        return self.reader(target, operation, payload, session=self.agent, trace=trace)

    def read(self, cap, trace, server):
        if cap == "runtime.init":
            # Readiness is scoped to the restricted shell. Probe both indexes,
            # report disabled capabilities separately from successful reads.
            events=[]
            def complete(stage):
                events.append(dict(schema="ui-init/1",type="stage",run_id=trace,stage=stage,
                                   sequence=len(events),status="complete",verified=True,progress=1,error_code=None))
            status=self.read("runtime.status",trace,server)
            require(status["maincore"]=="ready","RUNTIME_UNAVAILABLE","Core unavailable")
            complete("engine")
            self.read("owner.descriptor",trace,server)
            complete("permission")
            self.reader("MainCore","log.browse",{"head":"1"})
            complete("storage")
            for plugin,stage in (("D","tags"),("E","grammar")):
                try:self.signed(plugin,"index.declarations",{"after":"","limit":1},trace)
                except Fault as exc:
                    if exc.code not in ("FEATURE_DISABLED","AUTH_REQUIRED","ACCESS_DENIED","APPROVAL_REQUIRED","SESSION_EXPIRED","SESSION_REVOKED","POLICY_CHANGED"):raise
                    server.disabled.add(plugin)
                complete(stage)
            require(self.reader("UI","assets.manifest",{}).get("integrity")=="VERIFIED_LOCAL_HASHES",
                    "INTEGRITY_FAILED","UI verification failed")
            complete("integrity")
            server.ready=True
            events.append(dict(schema="ui-init/1",type="ready",verified=True,run_id=trace))
            return dict(schema="ui-init/1",run_id=trace,events=events)
        if cap == "runtime.status":
            result = self.reader("MainCore","status",{})
            return dict(maincore=result["maincore"], policy_version=result["policy_version"],
                        components=self.components, disabled=sorted(server.disabled), mode="trusted-local-preview")
        if cap == "spaces.tree":
            require(server.mount_admin,"NOT_SUPPORTED","Local management opt-in required")
            result=self.signed("G","space.list",{"view":"permission-tree"},trace)
            d=self.reader("B","ui.descriptor",{})
            require(d["policy_version"]==result["policy_version"],"POLICY_CHANGED","Refresh policy tree")
            local=[s for s in result["spaces"] if s.get("adapter")=="local"]
            require(len(local)<=2048,"RESOURCE_LIMIT","Registered tree exceeds UI limit")
            return {"registrations":[dict(storage_id=s["storage_id"],path=s["source"],
                kind="folder" if s["info"]["kind"]=="directory" else "file",
                snapshot=hashlib.sha256(canonical(s)).hexdigest(),mode="read-only",policy=result["permissions"][s["storage_id"]]) for s in local],
                "authority":"VERIFIED_POLICY" if result["external_policy_enabled"] else "UNAVAILABLE",
                "policy_version":result["policy_version"],"owner_review_state":hashlib.sha256(d["state_id"].encode("ascii")).hexdigest() if d["enabled"] else None,
                "external_write_supported":d.get("external_write_supported",False),
                "external_agent_supported":d.get("external_agent_supported",False),
                "external_delete_available":d.get("external_delete_available",False),
                "scope":"registered-local-sources"}
        if cap == "spaces.list":
            result = self.signed("G","space.list",{},trace)
            return {"spaces":[dict(storage_id=s["storage_id"],state=s["state"],mode=s.get("mode"),format=s.get("format")) for s in result["spaces"]]}
        if cap == "agents.status":
            require(self.agent is not None,"AUTH_REQUIRED","No active agent")
            result = self.reader("MainCore","auth.status",{"session_id":self.agent["session_id"]})
            return {k:result[k] for k in ("rwxd","expires","policy_version")}
        if cap == "owner.descriptor":
            descriptor=self.reader("B","ui.descriptor",{})
            return dict(enabled=descriptor["enabled"],policy_version=descriptor["policy_version"],
                        managed_storage_enabled=descriptor["managed_storage_enabled"],
                        approval_supported=False,external_read_approval_supported=descriptor.get("external_read_approval_supported",False),reason="ISOLATED_OWNER_REQUIRED")
        if cap == "dfcs.stats":
            result=self.signed("G","dfcs.stats",{},trace)
            # Never expose certificate, TECC, SID or delivery IDs to browser.
            require(result.get("scope")=="current_session" and len(result["pools"])==16,
                    "PROTOCOL_ERROR","Invalid scoped DFCS statistics")
            return {k:result[k] for k in ("scope","pools","capacity_bytes","max_entries","ud_interval_seconds","active_bytes")}
        if cap == "metrics.read":
            return server.metrics()
        raise Fault("NOT_SUPPORTED","Operation disabled")

