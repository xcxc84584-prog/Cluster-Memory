# P1-03 fifth-round implementation — managed declaration storage

## Verified previous stage
Commit 7d63fdb32695e1cdd5ada8b1bb02287c2b1da060, run 49224566106:
DE 107/107, ABC Beta 4/4, ABC RC3 5/5, ABC contracts 22/22.
Total 138/138, zero failures/errors/skips.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49224566106

## Managed Declaration EC (opt-in, owner pre-provisioned)
MainCore policy de_managed_only=true + de_beta_enabled=true + abc_beta_enabled=true.
A trusted administrator binds (EID, TECC, plugin, scope, policy_version) to one
existing managed S/F resource. Unique S/F binding. No agent binding endpoint,
no automatic migration or resource creation. If managed mode is on and binding
is missing/stale, fail closed, never consult legacy SQLite. If binding exists
but managed mode is off, also fail closed. Unbound legacy route remains only
when managed mode is off. Administrator setup is not a finished product UI.

Signed parent declaration request -> existing A normalization / B standard
scope grant -> private managed manifest -> signed child ABC READ (B/APM, C, FG)
-> D_T002/E_T002 pure semantic transition via Linker -> if changed, signed
ABC UPDATE with expected V/I and payload hash -> FG commit -> semantic receipt.
Existing ABC final commit fence checks child and parent request, session,
deadline, scope policy and binding. MainCore lock not held across FG execution.
Raw public abc.execute on reserved S/F is denied at admission and final fence.
Parent auth is not a new FG grant. No claim of security against trusted local
OS processes or direct administrator database edits.

Wire: de-managed-declarations/1, plugin/scope identity, bounded lifecycle event
history. Reconstruct declaration heads and receipts, reject duplicate operation
history, corrupt state, invalid transitions and stale revisions. Explicit
retry with same operation ID is idempotent when the current document can be read.
Shared pure semantics live in plugins/de_declaration_state.py, each D/E task
remains independent. Shared ABC resource command builder extracted from old
test helper. Metadata returns no raw payload/coordinates.

## Permission consequences and constraints
The actual full-document read requires R at ABC layer; replacement requires
W+D, even for a logical metadata CREATE. Scope permission also required.
Existing ABC rules classify signed user-supplied document bytes as external:
after replacement, the new origin is NOT automatically granted to Agent.
Owner read approval is still read-only. Repeated mutation requires legitimate
write/delete authorization on new origin. Scope _agent still fails closed
without trusted Creator/Origin proof. _allow remains pending until formal
approval workflow. Do not silently relabel generated/external data.
V/I CAS binds document mutation; existing B/APM P is checked by ABC transaction,
not a new caller P CAS. No general metadata instance or per-record FG adapter,
no cross-resource transaction. Whole-document rewrite is bounded beta (1 MiB)
and may exhaust space before logical event capacity. No automatic compaction.
No supported migration of existing SQLite data. No TB throughput claim.

## Tests
Five new tests: lifecycle/idempotency, document identity/corrupt history,
real signed parent/ABC read/update/owner read approval, raw bypass denial,
missing binding/no fallback, pending scope permission, parent grant revoked
between read and update. Tests use isolated temporary state and fixture-only
administrator setup. DDM floor DE 112 + ABC 4 + RC3 5 + contracts 22 = 143.
Latest code before report: 079722a158e570f013c4de8671fba2685912aa76.
Fifth-round CI result not yet verified; do not treat floor as PASS.

## Next
First verify full CI. Add real trusted administrator provisioning and a
non-escalating origin permission continuity design, then managed Instance
CRUD with current target identity and authorization, independent query
delivery fence, D3/E3 validators and RDS. Preserve raw resource reservation
when unbinding or retiring; no user-facing unbind route at present.
No main merge/release or full security certification.
