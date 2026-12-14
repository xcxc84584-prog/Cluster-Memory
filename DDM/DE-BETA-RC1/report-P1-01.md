# P1-01 third-round implementation — authenticated declaration metadata

## Verified prior round
Run 49220135222, commit 534a2758f01f4082ad51a639e32d5d6571125fba:
DE 87/87 PASS (51094 ms gate elapsed), ABC Beta 4/4 (4610 ms),
ABC RC3 5/5 (2407 ms). Total 96/96, no failures/errors/skips.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49220135222

## Implemented
- MainCore route de.declaration, opt-in de_beta_enabled, signed linker/1
  envelope, pre-provisioned metadata scope grant, policy version and TECC
  binding, session ceiling, durable accepted_requests reservation and
  final-time authority fence. Declaration and instance masks independent.
- Linker registry and D_T002/E_T002 internal Task files with AE/CP/VU/TrLog.
  Plugin manifests register internal opt-in declaration route; raw plugin
  entry remains disabled. SubCore declares the policy contract.
- D/E private declaration-mode SQLite stores, distinct from fixture stores.
  Scope derived from authenticated EID/TECC and granted logical scope.
  Declaration create/revise/deactivate/list; composite ID/revision pagination.
  Existing operation receipts permit explicit idempotent retry, never
  automatic replay. Instance methods reject declaration-mode use.
- CLI tag/grammar declaration create/list/revise/deactivate.
- Conservative beta limits: 8 items/page, 8192 UTF-8 bytes description,
  4096 declaration revisions per plugin store, at most 12288 receipts
  (one creation and up to two deactivations per revision). Capacity limit
  does not normally prevent retiring/revoking existing declarations.
- MainCore VU_NORMAL/VU_WARNING audit for admitted processing; no raw
  descriptions, keys, MACs or coordinates in these audit records. Early
  validation errors and full Task telemetry still need complete integration.

## Verification
13 new tests in tests/test_de_metadata_route.py: lifecycle, isolation,
class/session ceilings, revise permission, replay/MAC/unsigned rejection,
idempotency, policy/grant epoch, revocation, composite cursor, no instance
exposure, late final-fence rollback, CLI and audit, capacity and revocation.
DDM gate requires DE 100, ABC Beta 4, ABC RC3 5 (109 total).
Latest code commit 80040d34270efdf10fac9bc4165453c1385cbf2a.
Run 49222631145 observed queued for intermediate commit
ce55820f9a12d2ae62db42128f3f0b9c6773b36e, not final verification.
Do not claim 109 PASS without the actual final-run logs.

## Security and release boundaries
Trusted OS account only; no production owner provisioning or UI, no automatic
grant. Test-only provisioning is via isolated MainCore DB; not an Agent API.
Instance mask is reserved, not an active grant route. No C/B/G target
authorization yet, so no Instance CRUD, coordinate output, retrieval or
mounted List persistence exposed. D/E direct subprocess entry remains disabled.
The authority writer fence serializes bounded declaration work in this slice;
not a scalable cross-process authorization protocol or throughput benchmark.
Separate MainCore and plugin DB commits are not distributed atomic commit;
a committed declaration may survive failed response delivery. Retry uses a
fresh signed request and same operation ID; stale grants still fail closed.
Full deployment, secret scan, full regression, hostile-process isolation
and production admin workflow pending. No main merge or release.
