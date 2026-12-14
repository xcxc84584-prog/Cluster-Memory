# P0-02: staged Owner approval EC / contract

The owner approval path is deliberately NOT an Agent CLI/MCP/API operation.
A future trusted administrator UI/backend must provision the owner public key,
authenticate the administrator and enforce policy before calling this internal EC.
The local OS account is still trusted; this is not hostile-process isolation.

EC: MainCore CP (strict signed approval) -> G VU (pinned deployment/key epoch,
Ed25519, deadline, nonce, current V/I/P, live external origin range) ->
B transition via Linker -> G atomic write / policy epoch / receipt / audit.
No direct cross-plugin implementation imports from G. The user-private key
never enters Cluster Memory. No owner key taken from the approval payload.
No fixture_takeover in the new path.

Version 1 is deliberately limited to read enable (1000_auto) and deny
(0000_auto) on a still-live external origin interval in an existing managed
resource of at most 1 MiB. Existing B APM auto policy applies to ALL already
enrolled resource sessions, subject to their ceilings; it is not per-agent
delegation. A subsequent signed revoke advances P, invalidating overlapping
snapshot reads before finalization. A signature grants no resource enrollment,
no execute permission, no new origin creator status and no write/delete access.
Full per-principal grants, durable trusted provisioning and UI are deferred.

Approval binds deployment ID, owner key epoch, exact S/F/V/I/P, origin,
half-open original offset range, permission, nonce and issued/expires.
Maximum validity 30 seconds; unique nonce consumed in the same transaction.
Approval and revocation use the same scope checks. A stale approval is rejected;
owner must review the current manifest before retry. Old key epochs fail closed.
Authority row missing means NOT_INITIALIZED. No production routing enabled.
DDM must test valid approval, denial/revoke, tampering, wrong deployment/key,
expired/future, replay, stale CAS, non-live origin, forbidden permission,
missing provisioning and rollback on late expiry.
