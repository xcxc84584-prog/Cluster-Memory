"""Owner-side approval transaction task.

This is a host-side building block, NOT an OS isolation or IPC implementation.
Do not construct it in Gateway, Agent, or the browser. No key loading, network
listener, approval token export, or generic command execution is provided.
"""
import hashlib
import json
import secrets
import time
from threading import Lock
from common import require, Fault
from linker.b_policy_wire import rules, segments, signed_body, hex_value
from security_wire import canonical
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SCHEMA="owner-approval/1"
TTL_SECONDS=120
MAX_PENDING=16


def CP(draft, descriptor):
    """Build only a restrictive B overlay replacement, not a filesystem grant."""
    require(type(draft) is dict and {"rules","expected_policy_version"}<=set(draft)
            <= {"rules","segments","external_rules","expected_policy_version"},
            "INVALID_REQUEST","Exact owner draft fields required")
    require(descriptor.get("enabled") is True,"FEATURE_DISABLED","Owner authority not provisioned")
    require(type(draft["expected_policy_version"]) is int and
            draft["expected_policy_version"]==descriptor["policy_version"],
            "POLICY_CHANGED","Owner policy changed; prepare a fresh review")
    body=dict(contract="b-owner-policy/1",action="replace",state_id=descriptor["state_id"],
              expected_policy_version=draft["expected_policy_version"],rules=rules(draft["rules"]))
    if "segments" in draft:
        body["segments"]=segments(draft["segments"])
    if "external_rules" in draft:
        from linker.external_policy_wire import rules as external_rules
        body["external_rules"]=external_rules(draft["external_rules"])
    signed_body(dict(body,signature="0"*128),"replace")
    return body


class ApprovalTask:
    """Single trusted owner host; the authority still verifies signatures and CAS.

    confirm receives a detached preview and must be supplied by the protected
    local host, never an HTTP parameter. The host is responsible for displaying
    the entire replacement, current policy, and explicit human confirmation.
    """
    def __init__(self, reader, key, confirm):
        require(isinstance(key,Ed25519PrivateKey) and callable(confirm),
                "INVALID_ARGUMENT","Owner signer and trusted confirmer required")
        self.reader=reader
        self.key=key
        self.confirm=confirm
        self.fingerprint=hashlib.sha256(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).hexdigest()
        self.lock=Lock()
        self.pending={}
        self.generation=0

    def VU(self):
        d=self.reader("B","ui.descriptor",{})
        require(d.get("enabled") is True and d.get("owner_key_fingerprint")==self.fingerprint,
                "ACCESS_DENIED","Signer does not match the provisioned owner")
        return d

    def prepare(self,draft):
        body=CP(draft,self.VU())
        raw=canonical(body)
        with self.lock:
            now=time.monotonic()
            self.pending={k:v for k,v in self.pending.items() if v[0]>now}
            require(len(self.pending)<MAX_PENDING,"RESOURCE_LIMIT","Owner review queue is full")
            request_id=secrets.token_hex(16)
            digest=hashlib.sha256(raw).hexdigest()
            self.pending[request_id]=(now+TTL_SECONDS,raw,digest,self.generation)
        return self._preview(request_id,raw,digest)

    @staticmethod
    def _preview(request_id,raw,digest):
        return dict(schema=SCHEMA,request_id=request_id,digest=digest,
                    replacement=json.loads(raw),segments_mode="replace" if "segments" in json.loads(raw) else "preserve",
                    scope="restrictive-route-managed-segment-and-external-read-overlay",
                    warning="Review entire replacement; enabling external policy denies all uncovered local reads. No OS grant.")

    def cancel(self,request_id):
        hex_value(request_id,32)
        with self.lock:
            return self.pending.pop(request_id,None) is not None

    def revoke_pending(self):
        with self.lock:
            self.generation+=1
            self.pending.clear()

    def AE(self,request_id,digest):
        """Consume before confirmation; never replay a failed or ambiguous write."""
        hex_value(request_id,32)
        hex_value(digest,64)
        with self.lock:
            record=self.pending.pop(request_id,None)
        require(record is not None,"REPLAY_DENIED","Review missing or already consumed")
        expires,raw,expected,generation=record
        require(digest==expected,"ACCESS_DENIED","Review digest mismatch")
        require(time.monotonic()<expires,"PERMIT_EXPIRED","Owner review expired")
        require(self.confirm(self._preview(request_id,raw,expected)) is True,
                "ACCESS_DENIED","Owner declined the replacement")
        body=json.loads(raw)
        # Serialize local revocation against dispatch. Once dispatched, the
        # authoritative B transaction decides the outcome; cancellation cannot
        # undo a committed replacement. No automatic retry.
        with self.lock:
            require(generation==self.generation,"ACCESS_DENIED","Owner reviews revoked")
            require(time.monotonic()<expires,"PERMIT_EXPIRED","Owner review expired")
            d=self.VU()
            require(d["state_id"]==body["state_id"] and d["policy_version"]==body["expected_policy_version"],
                    "POLICY_CHANGED","Owner policy changed during review")
            require(time.monotonic()<expires,"PERMIT_EXPIRED","Owner review expired")
            signed=dict(body,signature=self.key.sign(raw).hex())
            return self.reader("B","ui.replace",signed)

    # Successful mutation audit is owned by MainCore/B's transactional TrLog.
    # Host admission/decline telemetry is a future protected transport concern.
