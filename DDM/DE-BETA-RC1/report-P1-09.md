# P1-09 — eleventh-round Managed DFCS integration and local PSChat verification

## Verified baseline
Tenth-round commit 4d5c586a44459e73afe6e234199c5bad794f3ba2:
DE/RDS 139, ABC Beta 4, ABC RC3 5, ABC contracts 22.
170/170 passed, zero errors/failures/skips. Run 49232523624.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49232523624

## Implementation
- Shared DD/UD/GT due-time function used by legacy G DFCS and new managed DE
  intent route. GDFCS_T005 implements persistent bounded read-only semantic
  intent queue in MainCore-owned SQLite, through internal Linker. Does not
  persist source data, session secrets or saved execution permits.
- Explicit de_dfcs_enabled and existing DE/instance/retrieval/managed flags.
  Signed tag/grammar dfcs submit/run/ack/rollback/stats. MainCore B READ scope
  grant, live session, EID, TECC, policy version and managed resource binding.
  The 16 RWXD pools are represented; only 1000 has an active managed route,
  0000 is always empty. No queued mutation, execution or RDS reservation.
- DD attempts immediate signed query; UD losslessly compresses canonical
  intent and makes it eligible at next interval; GT orders due intents by
  (due,seq) and blocks later due GT until prior one resolved. UD/GT are
  caller-driven ticks, not autonomous daemon jobs or atomic multi-intent
  batches. New child request authenticated using live session, parent
  admission and lease rechecked during ABC source reads and joint final
  FG -> MainCore fence. Receipt committed in the same MainCore writer
  transaction as final read linearization. No raw result bytes in queue.
- One claim per intent, 60-second lease, bounded retries by session lifetime,
  matching ACK/rollback, stale claim cannot complete newer claim.
  Same ID+fingerprint idempotent submit. ACK clears intent; rollback/lease
  timeout makes read eligible again. No exactly-once transport guarantee.
  Maximum 256 records and 1 MiB stored intents (policy can lower limits),
  64 KiB raw intent, session expiry bounds task lifetime; no silent eviction
  of active requests. No agent grant or automatic source authorization.
- Existing legacy G delivery path retains prior snapshot semantics. New
  managed path does not reuse queued raw snapshots because that would bypass
  fresh APM revalidation. Shared timing only; distinct persistence models.

## Verified code commit and tests
Code commit 1667d8b373de85e0118a836b3390310b90d15ecb.
GitHub Actions run 49236333566, exact commit:
DE/RDS/managed DFCS 146/146 (116953 ms);
ABC Beta 4/4 (4109 ms); ABC RC3 5/5 (3032 ms);
ABC contracts 22/22 (531 ms).
Total 177/177, no failures/errors/skips.
https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49236333566

PSChat local Windows test, isolated Temp clone, same code commit:
- C/F/G native build completed exit 0; UCRT64 g++.
  Native build task 1cf02d70-523f-4ca3-9296-3fcdc99ee42d.
  Native code unchanged between R10 and R11.
- Four new pure DFCS tests passed in 0.015 s (MSYS Python 3.12).
  Task 7d3bb64c-2897-49dc-9d84-495ae8e1d412 subsequently failed import of
  signed integration suite because PATH selected MSYS Python without crypto.
- Explicit Windows Python 3.13.5 / cryptography 45.0.5 rerun passed all three
  signed DFCS integration tests in 31.889 s, exit 0.
  Task e0d1c65e-029d-45e7-84c9-a3cb68e1dff8.
- PSChat intermittently returned powershell_unavailable; full local DDM
  submission attempts did not start. Do not claim full local 177/177.
- No live user data or policy changes; local isolated clone retained.

## Remaining
Source-change outbox/subscription, autonomous scheduler, maintenance
task dispatch, all other permission masks, managed mutation GT,
UD multi-intent consolidation and integrated RDS/DFCS receipt coordination
not implemented. No TB benchmark or production security certification.
No main merge/release.
