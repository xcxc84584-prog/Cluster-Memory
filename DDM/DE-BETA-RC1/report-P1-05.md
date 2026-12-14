# P1-05 seventh-round integration — managed Instance CRUD

## Verified baseline
Sixth-round commit def01485a052cb1732a987280e54c4f1a2dd09cd, run
49226695125: DE 115/115, ABC Beta 4/4, ABC RC3 5/5, ABC contracts 22/22.
Total 146/146; no failures/errors/skips.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49226695125

## Implementation
- Opt-in de.instance MainCore route and tag/grammar instance create/get/update/delete
  CLI; de_instance_enabled and de_managed_only must be true. Existing declaration
  and instance grants stay independent; B_T003 evaluates standard modes and
  A_T001 normalizes metadata_instance targets with generation CAS.
- D_T003/E_T003 implement pure semantic transitions through Linker. Shared
  append-only managed document reconstructs declarations, instances, generation,
  tombstones and operation receipts. Active references required for create/update;
  retired references can be read, revoked references cannot. Delete removes the
  live mapping, not referenced source bytes. No reused deleted IDs.
- Current owner-registered managed byte-gap source ranges only, max eight
  elements including grammar key, aggregate source bytes <=1 MiB, request
  body <=65536 canonical bytes. Source registry binds EID, TECC, plugin,
  scope and policy version to S/F. Reserved metadata resources cannot be sources.
  No general Word/Point, historical remap or arbitrary file access.
- Target reads are signed children of the authenticated parent EC using
  existing ABC READ/B/APM/C/FG; bytes discarded internally. Each target
  records V/I/P verified under FG final write lock. Source proof and registration
  revalidated at metadata append commit, with existing FG -> MainCore lock
  order. Get verifies metadata snapshot and target evidence under both locks
  before returning coordinate metadata, not source bytes. Logical deletion
  needs no source READ so unavailable mappings can be removed. Existing
  whole-document Metadata READ and gap INSERT still apply; new origins stay
  external and require explicit owner read and future gap permissions.
- No new automatic grants, no trusted admin setup endpoint. Existing parent
  session/TECC/policy/receipt checks, raw reservation, A/B and FG guards reused.
  Source V/I/P proof is deliberately conservative; any legitimate target change
  invalidates it. Not protection against arbitrary trusted local DB edits.

## Tests and limits
Five new tests: D/E generation and tombstone semantics; actual signed Tag
CRUD; actual signed Grammar create/get and source policy revocation; instance
grant denial and interleaved target revocation before commit; unregistered,
stale and out-of-bounds source rejection. Existing tests retained.
DDM minimum DE 120 + ABC Beta 4 + RC3 5 + contracts 22 = 151.
Code head before report eb87ec609c7ed1838703b52a03a55fc9c36d8e08.
No seventh-round PASS asserted until exact final CI completes.

No query-by-tag/grammar route yet; get is by ID only. No automatic historical
coordinate repair, general point interpretation, raw retrieval delivery, RDS
or DFCS. Instance state shares bounded event history (1 MiB) with declarations;
no guaranteed free space for retirement/deletion at capacity, no compaction.
New binaries understand instance events; earlier binaries reject them rather
than treating them as declarations. No downgrade migration or full system
security/performance certification. No main merge, release, or actual user
policy/data changes.
