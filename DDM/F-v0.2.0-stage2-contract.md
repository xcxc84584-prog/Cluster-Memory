# F Plugin — v0.2.0 stage two integration contract

Status: development, not a released root version. Stage one native DLL unchanged.
Transport: oneshot STDIO JSON only; no persistent named-pipe F worker.

## Interface
CLI `cm f calculate --id text --format builtin-local@1.0.0 --template utf8 --address 0`.
Reverse accepts the JSON coordinate object from calculate; preserve the same format, template and fixed-layout parameters. Explicit template binding is request-local, not a persistent registry. The F result contains format_ref, coordinate_version, function_id, revision, size, and coordinate or address.
G2_T011 accepts only a signed, MainCore-issued delegation to G/resource.snapshot. It verifies local mounted resource, format ref, regular file, authorized roots, descriptor/path identity, size and revision before/after reading. Internal snapshot data max 1 MiB or smaller MainCore buffer_limit; metadata-only fixed layout is not limited to 1 MiB. Metadata revision is SHA256 of storage ID, canonical resource ID, format, canonical path, Win32 volume serial, file index, size and last-write FILETIME. It is not a content hash, filesystem snapshot or hostile-writer protection.

## Authority
F is an independent process; it validates the signed parent through MainCore, attenuates to R=1000, and checks live authorization at boundaries. MainCore binds child scope to accepted parent digest, session, trace, storage, resource, format, expiration and permitted snapshot mode; no session secret is sent to F. Each parent has at most four children, each accepted once. Direct normal G resource.snapshot is denied; existing diagnostic native.read is unchanged. Delegated read is permitted for an authenticated F operation without enabling diagnostic native.read. Same-account clients holding a valid parent envelope may request its allowed child capability; this is not an adversarial local process or hostile-account security boundary. Parent lifetime is currently its request lease, not necessarily operation completion. No arbitrary adapters, writes or cross-resource delegation.
F checks revision again before result publication. A change after final check is not excluded. All calls preserve trace ID; no automatic retries or replay.

## Rollback / compatibility
DDM/baseline-v0.1.6-f-stage2 contains pre-change copies of maincore/security.py, linker/__main__.py, plugins/G/__main__.py, cm.py. Restore these four files together only after stopping any old process and reviewing current edits. New f_parent/f_child SQLite tables are additive; do not delete user state or keys. New files: maincore/f_delegation.py, plugins/G/tasks/G2_T011.py, plugins/F/__main__.py, tests/test_f_integration.py. Existing G native and stream code unchanged.
Validation uses isolated temporary state and source files, never user mounts.

## Outstanding
Persistent F function registry, cross-request binding identity, DSL/IR, sparse indexes, bounded shared cache, batch/parallel, GB text data plane, Named Pipe routing, C integration and full regression. Current CLI format/template explicitly chosen by caller; no claim of automatic selection across persistent bindings. 1 MiB integrated text cap is interim; native isolated cap remains 32 MiB. Dedicated tests log: DDM/v0.2.0-f-stage2-tests.txt. Initial test failure preserved at DDM/v0.2.0-f-stage2-initial-failure.txt (7/10 pass, two false source identity failures and one cascading test-session failure). G2_T011 now uses the existing Win32 handle identity routine from G2_T010 rather than comparing os.fstat/path.stat identifiers; test session restoration is in finally. Focused retest log: DDM/v0.2.0-f-stage2-retest.txt. Check actual completed evidence before release.
