# P1-04 sixth-round integration — append-only metadata and APM continuity

## Verified prior round
Commit df30779dfc8ff911c899a1eb345789045a9e5309, run 49225902503:
DE 112/112, ABC Beta 4/4, ABC RC3 5/5, ABC contracts 22/22.
Total 143/143, no failures/errors/skips. DE gate elapsed 70500 ms.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49225902503

## Implementation
Managed declaration route still reads the complete authorized bounded
document, reconstructs lifecycle state via D/E task, and now commits
only a single insertion into the canonical events array. The splice
proof checks canonical existing bytes, exactly one new event, unchanged
prefix events and exact reconstructed canonical bytes. Noncanonical
documents fail closed; no rewrite fallback. Existing ABC INSERT command
uses the same V/I CAS, B/APM gap policy, C splice plan and FG transaction.
Old extents and their Origin/APM records survive; document V/I changes.
New bytes alone get a new external Origin. Logical create/revise/deactivate
still require their original B scope masks, while the physical mutation is
INSERT and requires W plus existing APM gap authority; the full read requires R.

## Owner gap approval
Internal owner-gap/1 EC: distinct Ed25519 domain, pinned owner key,
deployment/key epoch, resource S/F/V/I/P, exact byte-gap position,
nonce, validity up to 30 seconds. Modes 0100_auto / 0000_auto only.
Atomic gap policy, P advance, shared nonce receipt and audit; late
expiry rolls back. The grant is revision-bound, not a perpetual append
permission; it uses the existing APM gap policy, also checked on UPDATE
where applicable. It does not grant access to origin bytes, bypass session
ceilings, or create new owner/creator provenance. No public CLI/MCP or
administrator provisioning endpoint. Existing owner origin approval
still read/deny only. New external origin remains inaccessible until
explicit approval; repeated declaration operations require authorized
read and a valid gap permission. No automatic inheritance for new bytes.

## Reservation hardening
MainCore durable de_managed_reserved set and binding triggers preserve
resource reservation across normal removal/rebinding, including backfill
of existing active bindings. Raw ABC route still denies reserved resources
at admission/final fence. No agent unbind route. Not protection against
hostile local database modifications; already-deleted pre-upgrade bindings
cannot be reconstructed automatically.

## Verification
Three new DE tests: canonical append splice/no rewrite; signed owner gap
late expiry rollback; owner gap mode/bounds/key/epoch restrictions.
Expanded actual signed managed declaration lifecycle test to assert original
APM records unchanged, new external event length, no new read grant, gap
signature domain/replay/deny/grant/stale version, second revision with
prior Origin preservation, and no raw bypass after unbinding.
Updated parent revocation test to interleave before INSERT.
DDM gate: DE 115 + ABC Beta 4 + ABC RC3 5 + ABC contracts 22 = 146.
Final run not verified at report creation. Test floor is not pass count.

## Limits and next steps
No automatic permission inheritance or general per-record physical CRUD;
logical DELETE/UPDATE are appended lifecycle events. Full document READ and
replay still O(document size), 1 MiB ceiling; no compaction or guaranteed
byte reserve for lifecycle revocation at capacity. Only canonical managed
byte-gap beta documents. Existing legacy SQLite metadata route remains
opt-in via prior configuration. Instance CRUD and target proof, independent
delivery fence, trusted admin UI/provisioning, formal allow approval,
external GF List persistence and D3/E3/RDS remain pending. No main merge,
release, live data changes, full security certification or TB benchmark.
