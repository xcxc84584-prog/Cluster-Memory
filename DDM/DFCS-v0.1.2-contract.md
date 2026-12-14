# DFCS v0.1.2 — EC contract and deployment gate

All operations enter G through Linker/1, authenticated G admission, then CP/VU/AE/TrLog. Required permission: 1000 plus diagnostic read opt-in. No source writes.

| EC | Task order | CLI | API operation |
|---|---|---|---|
| Read delivery | G2_T009 -> GDFCS_T001 | cm g native read | native.read |
| Poll delivery | GDFCS_T002 | cm g dfcs poll | dfcs.poll |
| Confirm delivery | GDFCS_T003 | cm g dfcs ack | dfcs.ack |
| Inspect queue | GDFCS_T004 | cm g dfcs stats | dfcs.stats |

MCP is not implemented.

## Input and state
Native read adds delivery=DD/UD/GT, delivery_id (mandatory for deferred modes), delay (GT seconds only). Poll accepts mode=UD/GT and limit=1..4; GT always returns at most one. ACK accepts delivery_id. No arbitrary destination or caller-defined permission scope.

pending -> delivered -> acked. delivered -> delivered on retry. pending/delivered -> expired on next queue operation after session expiry. ACK is idempotent, and releases payload; receipt history remains bounded by entry quota and expiry retention. Duplicate submit within the same session with same input returns existing receipt; different input conflicts. GT sorted by due and sequence, including unacknowledged items. Polling is the scheduling trigger.

MainCore owns quota, UD period, maximum delay, batch size, receipt history TTL. G registry transaction serializes queue changes. Persistent queue is a snapshot spool, not a reusable native-read cache. All queue rows belong to the submitting session, TECC, policy and RWXD 1000. A fresh session cannot inherit queued records. There is no cross-environment delivery.

## Acceptance
- General: DD bytes, UD lossless compression, ACK idempotency, GT order and delay.
- Security: scope isolation and revocation, duplicate ID mismatch, diagnostic gating (existing regression).
- Load: bounded logical payload quota and record count; no full stress benchmark.
- Other: persistent queue survives independent CLI process invocations; source backup exists.
- Full regression: tests/test_cli.py, tests/test_security.py, tests/test_dfcs.py.
- Output: DDM/v0.1.2-windows-tests.txt. A failed test blocks promotion.

## Rollback
DDM/baseline-v0.1.1 holds previous source files. Do not delete or overwrite user state. A downgrade leaves the added dfcs_delivery table intact; old code cannot consume queued items. Before a deliberate downgrade, finish authorized pending deliveries or explicitly accept their inaccessibility. New files can remain unused. No automatic destructive migration is performed.

## Unimplemented
No production security isolation, general 16-class payload routing, autonomous scheduler, cross-plugin delivery, streaming binary Linker, adaptive eviction, physical disk size cap, durable audit outbox, complete performance dashboard or exactly-once side effects. Pending revoked-session payloads are inaccessible but retained until expiry cleanup. Queue files are not encrypted.
