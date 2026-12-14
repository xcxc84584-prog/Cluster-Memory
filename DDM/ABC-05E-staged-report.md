# ABC-05E — Root Digest preview binding checkpoint
Status: staged, unverified, not integrated, not released.
## Changes
- linker/abc_root_preview_fixture.py: offline transaction preview with forced rollback, obtains F root/index/size/leaves descriptor, binds digest to a second HMAC fixture token, parent permit digest, principal/session/S/F/operation, plan and footprint. Recompute and compare descriptor on actual commit, verify token again immediately before publication. Existing guarded commit retains nonce, policy and V/I/P CAS. No durable staging, no independent MainCore signature, no production route.
- tests/test_abc_stage5e.py: seven test methods for preview rollback and repeatability, root tampering/payload integrity, divergent planner rollback, revocation after preview, expiry before publication, cross-permit binding and multi-survivor deletion.
## Evidence
Created both files successfully after previous permission failure. Remote test submission rejected powershell_unavailable; ps_status reports authorized=true, engineReady=false, executionReady=false. No test results for new code. Last completed cumulative regression 95/95 (78.373s); ABC-05D specialized 9/9 (0.632s), cumulative 104 not rerun. New planned cumulative count 111. Do not claim successful validation or throughput.
## Limits
Preview repeats planning inside SQLite writer transaction, then rolls back, rather than durable staged root publication. Root digest covers planner descriptor, not proof of a correctly authorized transformation against an adversarial planner. Trusted callbacks, fixture key/clock, no real MainCore/TECC linkage or OS sandbox. Existing F/G read-only and ABC disabled routes unchanged. No user data migration. Historical gap, actual durable stage, signed worker results, full TrLog, native data plane, GC and physical TB acceptance pending. Preserve 1TiB/500MB/s/512MiB targets.
## Next
When PS executionReady returns, run python -m unittest discover -s tests -p test_abc_stage5e.py -v, then full ABC suite. Validate actual persisted stage/commit design before opening any route. Additive files only; rollback by reviewing and removing new files if required.
