# P1-02 fourth-round implementation — ABC integration correction

## Verified third round
Commit 807e4bc3f713be85c03e93bd6cf80056f4c16e15, GitHub Actions
run 49222855520: DE 100/100, ABC Beta 4/4, ABC RC3 5/5.
Total 109/109; no failures/errors/skips.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49222855520

## Changes
- A_T001 accepts typed metadata_declaration targets in abc-command/2.
  Normalizes CREATE/READ/UPDATE/DELETE, operation ID, logical target and
  data_ref when applicable. No fictional file coordinates or location code.
  File pipeline still rejects metadata targets. DE declaration commands
  are constructed from the validated signed payload and bound by the Linker
  before D/E dispatch; no client-normalized command accepted.
- MainCore derives the authenticated session/policy ceiling and delegates
  declaration scope policy evaluation to the existing B_T003 via Linker.
  Standard _auto/_allow and disjoint '+' clauses; missing bits deny;
  PENDING returns APPROVAL_REQUIRED, not execution. B_T006 agent grammar
  validation is reused; declaration scope _agent fails closed because
  the store lacks trusted Creator/Origin evidence.
- Legacy bare four-bit scope grants fail with POLICY_MIGRATION_REQUIRED.
  No automatic upgrade to _auto. Old test grants explicitly reprovisioned
  in isolated tests; no user data or policy modified.
- linker/de_abc_read.py sends A-normalized precise-survivors range requests
  to the existing signed MainCore abc.execute route. Existing ABC B/APM,
  C and FG perform the actual read. Requires explicit byte-gap/fixture and
  binary/fixture binding; rejects points and unbound formats. Validates
  returned revision/ranges/length before local delivery. No new public
  retrieval route or direct storage access. No DE target permission grants.
- Added seven DE regressions (three metadata, one signed source integration,
  three adapter contract tests). Existing B/A contract suites added to CI
  (22 prior tests). Workflow concurrency cancels superseded runs per
  event/ref to avoid repeated intermediate Windows builds.

## DDM
Required: DE 107, ABC Beta 4, ABC RC3 5, ABC contracts 22, total 138.
This is a test gate, not pass evidence. Code/CI head before this report:
70f9c00ddba861f66d7603d3b1a30d4025037d2a.
No fresh fourth-round run results verified at report creation.

## Remaining boundaries
Declaration mutation still uses D/E private SQLite; no C/FG logical
metadata adapter yet. B_T003 scope decisions use no absolute resource
whitelist evidence (that requires verified target mapping); actual
source READ uses the existing ABC authorization pipeline. Scope _agent
does not grant access, nor does _allow acquire approval automatically.
Do not interpret this as a full implementation of all three permission
modes for DE metadata. Instance CRUD, integrated retrieval EC, supported
format binding resolution, trusted administrator provisioning, metadata
provenance, List writeback, autonomous validators, and RDS are pending.
Source adapter is internal client-side and requires caller-supplied
current manifest identity revalidated by ABC; it does not acquire that
manifest or link it to a DE query. Byte-gap beta is not general Word
semantics. Same trusted local account limitations apply. No main merge,
release, full regression, secret scan or TB performance claim.
