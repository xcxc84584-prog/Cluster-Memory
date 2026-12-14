# Release integration 01 — TrLog, non-security tuning, baseline CI

Base: 8c46526f17eb69560dbf79490177b49aa36f304b. This is an incremental release-candidate change, not a release approval.
## EC and interfaces
- MC-TRLOG-QUERY: CLI `cm log --plugin A --event ERROR --limit 20 --before ID` → Linker → MainCore local-principal gate → query CP → bounded AE → receipt. Existing local trusted-account boundary; no public network endpoint.
- MC-TRLOG-STATS: `cm log --stats --bucket-seconds 60 --limit 1000` → same CP/VU → bounded aggregation → UTC series. Error/VU-warning buckets flagged. This is a JSON UI integration interface, not a rendered admin UI.
- MC-TRLOG-CONFIG: `cm config list`, `cm config set page_size 50`, `cm config set stats_scan 2000`. Set requires signed session, W bit, live policy, replay check, then atomic mutation and audit. SubCore/other plugins do not own parameters. No permission-related parameters are writable through this interface.
- Existing `log.append` stores compact JSON, preserving every event and its fields. No semantic deduplication or deletion. Indexed event/id cursor, bounded scans. Does not shrink historical SQLite pages, migrate existing rows or claim TB log throughput.
- Existing local log append/list trust model is unchanged. No claim of tamper-proof logging, per-task complete coverage, network authentication, or all-plugin query VU. New configuration changes are logged; query/stats do not recursively emit additional log events yet.
## Release requirements still open
1. ABCDEFG per-task AE/CP/VU/TrLog coverage audit, durable DD security events and UD lossless batches; account/IP/rate and per-task VU audit evidence; UI rendering, log compaction/retention with lossless proof.
2. Expand bounded parameter registry to actually consumed non-security settings per plugin, CAS and scheduler integration. Existing knobs remain unchanged.
3. TB test: real allocated storage, bounded RSS, throughput/p95/p99, concurrency/failure recovery. No TB claim.
4. Activity-based certificates: design authority-owned request count, idle/absolute safety guard, replay and revoke fencing across F/G/ABC/DFCS; no unsigned renewal; do not change fixed session TTL in this patch.
5. Windows clean VM bootstrap including trusted Python/native compiler/artifacts, no global permission relaxation. Hosted CI is not a pristine Win11 VM proof.
6. Release: remove only demonstrated test-only ceilings after security/load acceptance, no removal of permission, audit or scope controls.
7. All sixteen DFCS pools: current production payload support remains 1000; 0000 denies ordinary tasks. TECC + policy + session partition, revalidate transfers, ACK/retry isolation required.
8. Autonomous maintenance: D/E durable leases, query-time gate, authoritative C evidence, bounded retries, no delete on UNKNOWN.
9. External List: existing RO mount; managed write must go through ABC CAS and explicit owner/APM authorization. Do not route fixture_takeover to Agent or invent provenance. Formal CLI/Linker wiring still open.

CI workflow added; record actual jobs separately after execution. No source version bump, no main merge in this patch.
