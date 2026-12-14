# ABC-05F-A — Durable Staging and Commit Contract (design only)
Status: proposed, not implemented. Prerequisite: full 111-case ABC regression on the 05E baseline.
## Objective and boundaries
Replace 05E rollback/recompute with a durable sealed candidate; preserve the black-box A/B/C/F/G contract and MainCore authority. Existing live F/G remain read-only and ABC disabled. No new UI implementation, no CLI policy mutation.
A normalizes; C computes exact footprint; B evaluates actual origin and gap permissions and issues authorization only after authority checks. F constructs immutable candidate roots through Linker node/data contracts; G persists/seals and publishes. MainCore owns session, TECC, revocation, delegated ceiling and signing policy. A/B must never receive bulk bytes. No direct cross-plugin DB opens or untrusted callbacks in the eventual live design.
## State machine
NEW -> STAGING -> SEALED -> COMMITTED; STAGING/SEALED -> ABORTED or EXPIRED. COMMITTED terminal. Abort/expiry cannot remove a committed root. Lost response means status query only. A retry of the same id and canonical digest may resume acknowledged staging under renewed authorization; a conflicting digest must reject. Never automatically retry unknown publication.
## Candidate and authority binding
stage_id, operation_id, request/trace, principal/session/TECC, S/F, base V/I/P, policy root/version, canonical command/plan/footprint hashes, data byte count/aggregate hash, root/index/size/leaves, reserved origin allocation, creation/expiry and contract version. Include a digest of the canonical full descriptor, not just root hash. Stage receipt must be independently authenticated, and B must obtain a trusted F/G descriptor before final permit. MainCore admission alone is not a commit permit. A client-provided digest is not proof that the transformation is authorized.
F/G verify actual staged nodes and blobs, permitted transformations, fresh origin IDs, and candidate range/size, not merely that a candidate hash matches itself. Multi-span UPDATE remains disabled pending explicit replacement semantics; historical gaps remain fail closed.
## Transaction protocol
1. Authenticate and preflight metadata; C plans and B validates exact scope against current V/I/P.
2. Reserve stage quota and an origin allocation scoped to stage; no reuse across competing sealed stages that may publish. G stage immutable objects in bounded batches and record acknowledgements; nothing reachable from Head yet.
3. Seal after validating full manifest/root closure and payload integrity. Seal is immutable; stage digest identifies exact bytes. Short final permit binds stage digest, base CAS, identity, operation, policy and expiry.
4. On publication verify permit, current policy/epoch/revocation, stage ownership, digest, SEALED state and expiry; atomically update version/head/receipt/nonce/stage state in one authoritative transaction. No reconstruction in this hot publication path. Competing stages may seal from the same base but at most one publishes. No cross-database atomicity claims; if authority and G live in separate stores, establish a real fencing/linearization protocol first, otherwise fail closed.
5. Status returns scoped durable receipt; no automatic replay. Cleanup only proven unreferenced objects after pins, historical roots and active stages considered. Failures must not expose uncommitted bytes.
## Proposed bounded resources (fixture first)
Use 4 MiB max data chunks and existing 64 MiB fixture payload budget; explicit stage quota and timeout; durable ack per batch. Do not claim these are TB release limits. Production limits and expiry are MainCore-managed; SubCore only caches authorized values. Reserve per-stage resources, enforce aggregate budgets, cancel/expire cleanly. Retain 1 TiB geometry, 500 MB/s standard verified throughput, 512 MiB aggregate RSS targets; measure stage and publish separately. TrLog records trace, stage, result, durations, counters and VU decisions without key or payload contents.
## Acceptance cases
- Before seal crash, resume with exact acknowledged digest; conflicting operation or cross-session access refused.
- Crash after seal before commit: no head change, candidate survives reopen; expired or revoked stage cannot publish.
- Concurrent candidates from same base: exactly one CAS success. Policy P change invalidates all old permits.
- Tampered blob/root/index/footprint/receipt, wrong stage or origin reservation, replay and expired permit: reject without head/receipt/nonce mutation.
- Commit crash before and after atomic linearization; verify stage status, root references, receipt and nonce consistency.
- Empty root, single splice, multi-survivor DELETE, historical read preservation, GC pins and bounded quota.
- Performance: publish path does not call F planner a second time; separate actual timings, RSS and verified throughput. No TB claim without physical tests.
## Gate
05E focused test 7/7 passed, 3.497s (task b52a5c4f-7b2c-4938-ac9a-70c1a92d764a, exit 0). Full 111-case submission rejected powershell_unavailable; engineReady=false, executionReady=false. Keep implementation behind the gate. This file is a proposed specification, not an executable module or a release.
