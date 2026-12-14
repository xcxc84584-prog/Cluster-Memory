# P0-02 second-round implementation — Owner approval EC

## Verified prior round
Baseline commit 3216fab5ea57609fc2ea42dffba520d79ab9de4e,
Actions run 49217174756: DE 75/75 (55859 ms gate elapsed),
ABC Beta 4/4 (4015 ms), ABC RC3 5/5 (2406 ms).
No failures, errors, skips or expected failures. Total 84/84.
Evidence: https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49217174756

## Implemented
- linker/apm_owner_wire.py: exact owner-approval/1 schema, bounded range,
  read/deny permission only, signed deployment/key epoch and deadlines.
- maincore/apm_owner.py: domain-separated Ed25519 verification against pinned
  public key, active status, key epoch and expiration.
- linker/apm_owner.py: internal EC composition; no agent CLI/MCP/API registration.
- plugins/G/managed_apm.py: additive pinned-key/receipt tables, atomic signature,
  nonce, V/I/P CAS, live external origin coverage, B transition, P advance,
  digest audit and late deadline check. Receipt and policy rollback together.
- tests/test_de_owner_approval.py: eleven isolated tests.
- tests/test_de_fg_mount02.py: one additional signed MainCore managed List
  update/readback regression via the internal Owner EC. Previous fixture regression retained.
- DDM coverage floor: DE 87, ABC Beta 4, ABC RC3 5; total minimum 96.

## Deliberate limitations
Read/deny only; current managed resource <=1 MiB; existing auto policies are
resource-scoped, not an agent-specific grant. Pinned key state is stored in the
G trusted beta authority database, not yet a MainCore-managed production
provisioning/revocation service. Key deactivation prevents future approvals;
it does not retroactively remove previously committed resource permissions.
Explicit signed deny and P increment revoke those permissions. No private
key supplied or stored in the system. No operator UI, no direct administrative
CLI, no automatic origin grant. Signature expiry applies to approval
submission, not the lifetime of committed permissions. No anti-rollback
protection for hostile local state or authenticated administrator provisioning.
Internal adapter is trusted in-process only; complete production Task
AE/CP/VU/TrLog, per-task TECC and formal transport still pending.
Owner receipts currently retained; bounded GC and audit telemetry pending.

## DE admission next step
D/E manifests remain disabled. Before activation, implement MainCore
authoritative metadata scope grants (separate declaration and instance
rights), signed linker/1 admission, session+TECC+policy version binding,
replay/final-time checks, per-plugin Task/EC route registry, and no raw
fixture exposure. Query returns no coordinates or data before target C/B/G
authorization. Do not conflate structural validation with authorization.

## Evidence and release
Second-round target 96 tests is a coverage requirement, not pass evidence.
Latest reviewed second-round code at c1ad95108cce7cce5916bfe481641aa9e26ca254.
Earlier second-round run 49219729508 observed in_progress. Final results
unverified at report creation. No real user data or live grants accessed.
No main merge, no release, no full regression or security certification.

## CI feedback and GC compatibility repair
Run 49219729508 at 097dc951e11b644f94e90ea578b1f807295856ac:
DE 83/83 PASS; ABC Beta 4/4 PASS; ABC RC3 3/5 PASS (1 failure, 1 error).
The GC refused the two new root-free owner tables, as intended for unknown schemas.
Commit 9e6045f94520981eea423f316826546d0ba414f7 explicitly recognizes just those two tables; all unknown tables continue to fail closed. Neither owner keys nor receipts are collected. Added test to verify preservation, replay rejection and unknown-schema rejection. Final revised CI remains unverified at report update.
Evidence: https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49219729508
