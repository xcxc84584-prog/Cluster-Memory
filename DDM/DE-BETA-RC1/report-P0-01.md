# DE Beta RC1 P0 — baseline and mounted-cache concurrency

Status: development branch, acceptance NOT verified. Main unchanged.
Base: 8c46526f17eb69560dbf79490177b49aa36f304b (handoff-only commit).
Prior code baseline: 05341513faf0efa009116976c77ab9b665d3a84c.

## DDM scope before production routing

Windows 2022 / Python 3.11 / UCRT64 C++20; build C/F/G from source.
Baseline gate runs DE (71 historical tests, now minimum 75), ABC Beta (4),
ABC RC3 (5) separately with temporary CM_HOME; no skips or expected failures
count as success. JSON evidence records counts, commit, run, elapsed time.
These are suite-level regression measurements, not full Task/EC TrLog or
VU telemetry, not a general load/security certification. Full regression
and secret scanning remain required before release.

Baseline workflow commit c34d2ffa5151252349c9e545dc57e6aef6abdc9f:
Actions run 49216916291 completed successfully; all three job logs verified.
- DE: 71/71 PASS, 0 failures/errors/skips, 27.846 s test runtime (job 151409372487). RealGF.test_signed_managed_replace passed.
- ABC Beta: 4/4 PASS, 0 failures/errors/skips, 5.042 s (job 151409372409).
- ABC RC3: 5/5 PASS, 0 failures/errors/skips, 2.668 s (job 151409372215).
These counts apply to the pre-cache-fix baseline only; patched runs remain unverified.
Evidence: https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49216916291

## Concurrent cache correction

Affected staged files: plugins/D/mounted_lists.py and plugins/E/mounted_lists.py.
Observed race: both readers may capture the same cache state; the later
completion of an earlier GF read can overwrite a newer verified result.
Likewise a delayed failed read can delete a concurrently refreshed cache.

Correction: compare the previously observed cache row (identity and raw bytes)
inside the SQLite writer transaction after mount generation verification.
On mismatch, refuse to return or publish the losing snapshot (CACHE_CONFLICT).
Failure invalidation deletes only the exact observed row for the same mount
generation; the failed caller still receives its original error, with no fallback.
Opaque revisions are not ordered; callers must retry and revalidate, not assume
that the first publisher is the latest GF revision. This is an optimistic
publication guard, not a distributed snapshot or proof of authorization.
Existing mount and source access rules, fixture gates and plugin isolation remain.

Four deterministic regression cases in tests/test_de_fg_mount02.py:
Tag/Grammar stale completion and Tag/Grammar late denial. Existing denial tests
remain unchanged. Test count floor raised from 71 to 75.
No performance benchmark or executed pass/fail evidence yet.

## Security and integration blockers

No production D/E route enabled. Signed managed update continues to treat input
as external provenance. No automatic grant, no fixture_takeover Agent API, no
change to 1101_agent, no external mount write. Formal owner approval must use
trusted MainCore administrative identity, bind the specific origin/range/version
and policy epoch, and enforce final-time revocation; design/implementation pending.
Declaration lifecycle atomicity, query-time target proof, runtime event subscription,
formal owner provisioning and complete CLI integration are still pending.

Local runtime could not clone the remote (DNS/network unavailable); GitHub
connector reads and writes succeeded. Windows CI is the verification path.
Rollback by reverting these branch commits; no actual user state was accessed.
Do not merge or release until CI evidence is reviewed and P0 blockers resolved.
