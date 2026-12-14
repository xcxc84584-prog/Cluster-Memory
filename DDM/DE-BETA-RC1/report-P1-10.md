# P1-10 — Twelfth-round maintenance watch and owner binding

## Verified previous stage
R11 code 1667d8b373de85e0118a836b3390310b90d15ecb, CI 49236333566:
177/177 PASS. Local PSChat C/F/G native compilation 3/3, new DFCS tests
7/7. Previously pending legacy G DFCS task 100383eb-8cae-45b1-93f7-373e64b6f372
completed exit 0: 6/6 PASS in 137.956 s. Total local functional tests 13/13
for R11, not the full 177-test local DDM.

## Maintenance watch
- Opt-in de_watch_enabled + existing de_maintenance_enabled, instance and
  managed DE policy. Signed instance.watch.scan/run/stats through MainCore;
  all watch controls require scope R+W+D (1101), and existing session ceilings.
  D_T006/E_T006 choose bounded candidates with active declaration references.
- Scan loads authorized Metadata via ABC READ. Joint FG -> MainCore writer
  fence verifies metadata V/I/P, source registration and parent authority.
  Observe source head V/I/P (or missing marker) internally, only return
  counts and version-bound metadata cursor. This grants no source byte access.
  The maintenance worker still must pass actual ABC READ/APM for all data.
  Owner-approved maintenance scopes can observe source-change activity via
  aggregate queue state even when source APM denies bytes; no raw source
  stamps or coordinates are returned by scan.
- Polling-based source change detection, NOT push subscription or transactional
  FG outbox. First observation queues validation; subsequent equal fingerprints
  (generation and ordered source stamps) are coalesced. A changed fingerprint
  supersedes old lease. Pages 1..16; full page may yield an empty next page.
- Durable MainCore de_watch queue: scoped by session/EID/TECC/policy/plugin/
  scope/binding; max 4096 rows globally. Expired session entries removed on
  subsequent activity, no active silent eviction. One lease per work item,
  60s expiry, operation ID preserved for retry, backoff up to 256s.
  PENDING/RUNNING/KEEP/REPAIRED/QUARANTINED/RETRY/STALE. Signed worker
  claims one eligible job, derives fresh signed instance.maintain, checks
  parent scope and lease through existing source/FG final fence. Actual
  Generation CAS repair and prior receipt recovery reused. No saved secret,
  source bytes, new permissions, or automatic deletion.
- Completion is advisory and follows authoritative FG commit. Crash recovery
  uses same operation ID and existing repair receipt. Superseded jobs cannot
  finish new jobs. A scan may enqueue a further validation when generation
  changes. Caller drives scan/run; no daemon, automatic external schedule
  or event subscription implemented. No per-source reverse subscription
  index or persisted quarantine query gate.

## Owner binding
- Internal trusted MainCore de_owner_binding.execute, separate Ed25519
  domain de-owner-binding/1. Existing pinned owner key; exact deployment,
  key epoch, EID/TECC, plugin/scope, policy version, source S/F/V/I/P,
  nonce, 30s submission window. Zero I/P allowed. Exact current FG
  manifest checked under FG lock, MainCore transaction checks live policy,
  enrolled environment, existing scope grant, reservation rules.
- bind_metadata attaches existing nonempty <=1 MiB FG resource to an
  unbound scope, rejects previously reserved or registered source.
  register_source attaches existing nonreserved source to existing binding.
  No arbitrary file path, scope creation/grant, FG session enrollment,
  new resource creation or implicit Origin/APM approval. Metadata bytes
  and format/identity are validated by normal authorized DE reads, not
  by this attachment operation. Owner must prepare valid resources.
- MainCore nonce receipt prevents replay within validity; expired receipts
  collected on subsequent operations. Final signature/expiry check before
  authority commit. No Agent-facing CLI/MCP, owner enrollment UI, detach
  or rebind, external list mount or migration. Trusted local beta model.

## Tests
Eight new tests: three watch queue contracts, two signed watch workflows,
three signed owner binding tests. First local run of owner tests revealed
valid initial I/P zero rejected; fixed wire validation and reran all three.
Watch tests: local commit 1d9b7cbb7d95ee368b9bed67f14184c32435e228,
task d2554dcc-fcad-48b3-aa9b-e6f3727cdd5b: 3/3 in 0.005s, 2/2 in 33.294s.
Final code 22398325b375498bf5a3b02824441b00ec376f09, owner local task
8af5b906-e356-467e-aa60-c25de3ecdbfe: 3/3 in 13.114s, exit 0.
Final local DDM task 2007a100-93f0-4745-bb5c-a55823f0ef53 started:
ABC beta 4/4 16221ms; ABC RC3 5/5 1504ms; ABC contracts 22/22 2246ms.
DE pending at report creation.
Final code CI run 49238632669: ABC beta 4/4 (3891ms), RC3 5/5 (2641ms),
contracts 22/22 (500ms), DE 154/154 (148703ms). Total 185/185 PASS,
zero failures/errors/skips. Exact tested code 22398325b375498bf5a3b02824441b00ec376f09.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49238632669
No main merge/release, live user data changes, full TB throughput or
production security certification.

## Remaining
Full local DDM confirmation, transactional source-change notification/outbox,
autonomous worker scheduling with explicit delegated authority,
formal administrator UI/provisioning and GF external List mount,
remaining DFCS permission pools and write scheduling, resource quotas/
compaction and security/performance benchmarks. Keep read-only DFCS
restriction until delayed mutation receipts and authority are implemented.
