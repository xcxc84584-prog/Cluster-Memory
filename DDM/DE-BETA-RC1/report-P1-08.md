# P1-08 tenth-round integration — RDS session and maintenance receipt recovery

## Previous-stage evidence
Ninth-round commit 5e6555e4cb6fca082a6afe987cb2bbefb383ba31, run
49230954500: ABC contracts 22/22, ABC Beta 4/4, ABC RC3 5/5 verified,
zero failures/errors/skips in those suites. DE job was cancelled when
the tenth-round branch updates superseded the run; no completed DE
gate result. Do not claim 163/163 PASS. Tenth-round DE gate includes
all previous tests.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49230954500

## RDS runtime
- Opt-in de_rds_enabled plus existing managed DE/instance/retrieval flags.
  Signed de.instance actions instance.rds.begin/ack/rollback/end, CLI
  tag/grammar rds begin/ack/rollback/end. Query opt-in with rds_session
  or --dedup RDS_SESSION; plain retrieval unchanged. MainCore B R scope
  authorization required on every operation. Control commands manage
  delivery state, not ABC data mutations. No client-supplied history or
  source proof. Session owner digest binds authenticated session/EID/TECC,
  policy version, plugin, scope and managed resource binding.
- RDS_T002 interval subtraction on freshly authorized G origin spans.
  Partition text by S/F/binding/V/I/P/origin, with session scope implicit.
  Conservative cross-version/policy behavior: re-deliver when V/I/P changes.
  Suppress repeated data within a page and committed history. Preserve full
  verified source coordinates/coverage/Describe and original origin evidence;
  replace raw data with delivery chunks carrying origin/start/end/base64.
  delivered_bytes and suppressed_bytes count payload bytes, not tokens.
  Coordinates/Describe are not deduplicated. Digest binds full result
  before adding session/receipt/digest/expires/state fields.
- RDS_T003 durable SQLite ledger under MainCore writer transaction.
  Max 128 live sessions (15 min or auth expiry, whichever earlier);
  max 4096 merged spans per ledger; one pending receipt per session,
  60-second reservation or session expiry. No payload persisted.
  Reserve under joint FG -> MainCore final authority fence, and recheck
  parent after filter. Every query re-reads/re-authorizes source before
  applying history. ACK matching session/receipt/digest merges only reserved
  delta. Rollback/expiration never changes committed history. End removes
  session. Last ACK/rollback idempotent; older receipt rejected after
  newer terminal receipt. Preflight rejects pending/foreign sessions.
  Expired sessions collected on begin; not a daemon. Explicit ACK asserts
  client received complete page; no independent proof of transport success.
  No exact-once guarantee, no cross-session reuse, no coordinate/Describe
  dedup, no C++ runtime benchmark. Existing retrieval budget still applies;
  response frame bound checked again after filtering.
- Cursor bound to RDS session as well as query and metadata version.
  RDS remains a delivery optimization, never an access permit or read cache.

## Maintenance recovery
- Add operation_id/plan_digest columns with migration to advisory ticket.
  Record exact instance.update plan digest before FG commit, retain
  generation/ticket/metadata CAS. On same signed maintenance retry,
  D/E tasks verify authoritative operation receipt matches planned digest,
  expected generation+1 and instance ID. Under joint metadata/authority
  fence mark advisory ticket REPAIRED without a second FG append.
  Result is historical repair receipt, not current mapping authorization.
  Unknown receipts require normal validation; no repair inference from
  generation alone. Old tickets without plan digest cannot be recovered
  by this mechanism. No autonomous scheduler/event subscription or
  durable source-change outbox implemented this round.

## DDM
Seven new tests (four ledger/difference, three signed route); expanded
maintenance test with post-commit interruption recovery. Target DE 139 +
ABC Beta 4 + RC3 5 + contracts 22 = 170. Exact latest CI not verified
at report creation. No main merge/release or real user data modification.
Remaining: source-change subscription, scheduler and terminal-ticket GC,
general coordinate/Word, owner provisioning, full DFCS, native RDS
performance and security regression. No TB throughput certification.
