# P1-06 eighth-round integration — Retrieval EC and read-time validation

## Verified baseline
Seventh-round commit 6705a5934dd50772689c86bdd786afbd1aafa44f, run
49227919494: DE 120/120, ABC Beta 4/4, ABC RC3 5/5, ABC contracts 22/22.
Total 151/151, zero failures/errors/skips.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49227919494

## Implementation
- Opt-in signed instance.query (de_retrieval_enabled=true in addition to
  existing managed instance/de flags). CLI tag/grammar instance query.
  A_T001 normalizes a typed metadata_instance_query READ with query digest;
  existing B instance R grant, MainCore session ceiling, source registration
  and actual ABC B/APM source authorization remain mandatory.
- D_T004/E_T004 independent Tasks via Linker, shared pure candidate selection
  and read-time survivor classifier. Tag exact declaration reference;
  Grammar EXACT/CONTAINS/WITHIN/OVERLAP in stored anchor-version domain
  (not cross-version matching of current keys). Revoked references hidden.
- Pages 1..4 (default 2), cursor bound to metadata V, query identity and last
  delivered ID. Full page may be followed by an empty page. No unverified
  next candidate IDs. Query key for Grammar is also independently authorized.
- Read signed ABC children with C PRECISE_SURVIVORS (11) and explicit managed
  byte-gap binding. Current V/I/P stamped under existing FG transaction fence;
  reuse private identical-range proof within one request only. All source
  stamps, registrations, metadata V/I/P and parent grant rechecked at joint
  final FG -> MainCore fence. Data payload delivered base64, associated with
  current coordinate segments, original DataID, coverage. Grammar Key proof
  returns geometry only, not key bytes. Never deliver unverified candidates.
- Historical insertion splits preserve original surviving bytes; partial
  surviving Data is marked PARTIAL; Grammar Key requires complete single
  range. Missing/deleted/ambiguous mapping fails closed as MAPPING_QUARANTINED
  where detected; authorization failure stays denial. One failed candidate
  rejects entire page, no partial delivery. No persistent quarantine record,
  no auto repair writes or deletion. Reprojected result is read-time only.
- At most 33 distinct child source reads, 1 MiB total anchor bytes, 1 MiB
  aggregate delivered bytes, 64 segments per element and response frame bound.
  Existing 30-second parent permit and per-session request quotas apply.
  B/APM source validation still requires enrolled source and current policy.
  No automatic grants or administrative provisioning exposed.

## Tests
Six added signed integration tests: Tag retrieval and cursor/insert split,
Grammar four matching modes, source revocation after private read,
explicit feature opt-in, partial/deleted mappings, split key isolation.
Existing CRUD tests retained. DDM floor DE 126 + ABC Beta 4 + RC3 5 +
contracts 22 = 157. Latest eighth-round result not verified at report creation.

## Boundaries
Read-time D3/E3 behavior is a staged validation path, not the complete
persistent validator/scheduler. Existing instance.get and create/update
retain current-revision-only rules. Query matches old anchors as recorded;
no automatic cross-version key matching. No point or general Word binding,
migration, persistent quarantine queue, deletion/repair CAS workflow,
RDS session/ACK, or DFCS production scheduling. No guarantee of delivery
after final linearization point, no full security/performance certification,
no main merge/release, no actual user policy or data changes.
