# ABC-05B — isolated ABC control and guarded READ
2026-12-14 (Asia/Taipei) | focused-tested fixture, not integrated, not released
## Implemented
- linker/abc_worker_fixture.py and abc_isolated_fixture.py: allowlisted A/B/C one-shot subprocesses, linker/1 request/trace correlation, strict request/reply shapes, 2MiB control frame validation, 30s timeout, Python -I, no explicit permit key sent. Capture-output size checked after process exits; not a hard memory/OS sandbox or authenticated channel. No live routes.
- C_T004: current projection of explicit byte-gap READ using native C++20; multiple survivor ranges, 4MiB total cap, current V/I CAS.
- G managed_read_guard.py: fixture metadata gate, exact R footprint check before blob retrieval, verified hash and range reconstruction. SQLite writer lock serializes policy updates and read until transaction completion; blocks competing writers and is not a scalable read lease. No historical raw-data read path.
- linker/abc_ec_isolated.py routes ABC preparation/read through shared trace dispatcher; F/G and permit issuer still trusted in-process. abc_ec_fixture.py gains optional dispatcher, old default retained for regression; backup DDM/ABC-05B-abc_ec_fixture.baseline.py.
## Evidence
7/7 specialized PASS, 11.936s, exit 0, PS task aa89b1b3-672b-43c5-a49e-ca37d91e223e; DDM/ABC-05B-specialized-tests.txt. Separate-process mutation, disjoint survivor READ vs denied envelope, deny before corrupted blob read, approval/metadata/session/stale state, concurrent revocation, route/frame validation and response correlation.
Cumulative ABC 87/87 PASS, 58.033s, exit 0, PS task d83c420a-b731-4a10-b173-ee35396f7864, queue 14ms, shell 62861ms; DDM/ABC-05B-focused-tests.txt. This includes the previously revoked 80-case regression in a newly authorized turn. All five production Plugin.json hashes checked unchanged: A/B/C disabled, F/G read-only. No user data changed.
## Limits
Not real MainCore/TECC, not authenticated process identities/metadata, no OS hostile isolation, no signed worker replies, no live Linker integration. Fixture policy epoch remains separate from manifest P; no real UI approval, multi-span mutation, historical gap affinity, actual Unicode coordinates, production TrLog, binary IPC, native throughput or TB acceptance. Test-only direct callbacks and unrestricted fixture seeding remain. READ locks writers; future bounded read leases/checkpoints needed. No full legacy regression.
## Next
ABC-05C: authoritative resource policy generation/P, MainCore authenticated channel and signed metadata, stage/commit digest binding, multi-span mutation and gap semantics. Keep production routes disabled. Preserve 1TiB/500MB/s/512MiB targets.
## Rollback
Restore only abc_ec_fixture.py from backup after checking changes. Other files additive, no production manifests or migration.
