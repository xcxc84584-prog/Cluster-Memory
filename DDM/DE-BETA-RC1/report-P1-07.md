# P1-07 ninth-round integration — durable maintenance and RDS origin evidence

## Verified previous stage
Commit 2ca2ad49474541c7aa9f683bf45bc98ef90e79ac, run 49229739348:
DE 126/126, ABC Beta 4/4, ABC RC3 5/5, ABC contracts 22/22.
Total 157/157, zero failures/errors/skips.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49229739348

## Maintenance EC
- Opt-in signed instance.maintain through existing de.instance MainCore route;
  CLI tag/grammar instance maintain --scope ... --file ... . Request only
  id, expected generation, operation_id, no caller-provided repair geometry.
  de_maintenance_enabled=true, managed instance feature, B R and W+D
  scope authorization, actual ABC R and gap INSERT authority required.
- MainCore durable advisory de_maintenance table, scoped to reserved metadata
  resource, plugin, private scope and instance ID. Generation, ticket, metadata
  revision, state and reason. PENDING/KEEP/REPAIRED/QUARANTINED/RETRY.
  Max 4096 records globally; no automatic eviction. Newer ticket supersedes
  older pending ticket; stale generation cannot finish or commit.
- D_T005/E_T005 plan from the authorized C PRECISE_SURVIVORS READ results
  through Linker; no raw payload returned on maintenance. Retain first DataID,
  deterministic split IDs, preserve Describe references, require complete
  unsplit Grammar key. Partial surviving Data may be rewritten to surviving
  ranges. Existing instance.update validates active references, resource
  limits and generation, then persists append event via ABC INSERT.
- Actual metadata commit remains authoritative. Source V/I/P and registration,
  metadata V/I/P, parent permission and current ticket rechecked under existing
  FG -> MainCore lock order. No permission elevation. New external metadata
  event remains unreadable until legitimate owner approval.
- Failed/unknown geometry records QUARANTINED, denial or other validation
  fault records RETRY when parent authority still holds. No automatic delete
  on ambiguous failure, no raw source leakage. Ticket is advisory only:
  not a query gate, not a permission, not a durable repair receipt. Completion
  recorded after authoritative commit; crash or write/final-fence failure can
  leave PENDING. Next signed maintenance tick must reload current generation.
  No daemon, event subscription, automatic scheduling, terminal-ticket GC or
  public queue status/list endpoint yet. No auto deletion of fully vanished
  mappings; existing explicit instance.delete remains the authorized path.

## RDS preflight
- Authorized FG SnapshotRead derives ordered origin/start/end intervals from
  the same extents used for returned bytes. Internal opt-in ABC READ only;
  raw public ABC calls cannot request origin evidence. Existing authority
  and final snapshot checks apply.
- Retrieval Data result includes rds-origin/1 evidence: S/F/V/I/P, binding,
  ordered half-open origin spans, SHA256 of delivered bytes. Validate total
  interval length exactly equals data length; max 4096 spans per delivery;
  retain aggregate 1 MiB and frame bounds. Key proof omits origin evidence
  from its public result. No Creator identity or policy data in evidence.
- Evidence is a server-derived descriptor, not a signed transferable permit
  or ACK. RDS must derive authority/session partition server-side and use
  fresh proof; no trusting client echoes. No dedup session or ledger commit.

## Tests
Six new tests: real signed KEEP/repair and generation conflict, source
denial -> durable RETRY, split Grammar key -> durable QUARANTINED,
superseded tickets, Describe preservation, origin interval byte conservation.
Expanded existing historical retrieval test with origin identity/hash checks.
DDM floor DE 132 + ABC Beta 4 + RC3 5 + ABC contracts 22 = 163.
Code head before report 6ebc7c7a08da40b3345d0c4227934dba54deaaff.
Ninth-round CI not yet verified at report creation.

## Remaining
Source change subscription/outbox, scheduler, persistent query isolation and
verified terminal deletion workflow, queue recovery/GC/status; RDS
reserve/delivery/ACK/rollback and version-aware dedup; DFCS; general Word
formats and owner provisioning. Existing bounded byte-gap beta and full
metadata read/replay, 1 MiB document, no compaction or reserved retirement
capacity. No main merge/release, live data changes, or production certification.
