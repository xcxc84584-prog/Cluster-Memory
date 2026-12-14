# Cluster Rule 01–11 — v0.1.6-alpha-win1

| Rule | Current implementation |
|---|---|
| 01–02 | G 18 business Task files with CP/VU/AE/TrLog; G2_T010 has optional synchronous and SPSC pipeline C++20 AE via internal ABI; core helpers and security orchestration not all Taskized |
| 03 | 14 linear G ECs plus dedicated native.stream EC; CLI and internal API; no complete MCP/EC manifest |
| 04 | UTC, account, request, EC, Task, durations; security decisions logged; no full HTTP/frequency/charts |
| 05 | Independent G process; dynamic plugin replacement absent |
| 06–07 | MainCore policy authority, SubCore schema/version; no protected persistent policy cache or admin GUI |
| 08 | One-shot STDIO or opt-in authenticated Windows named pipe broker; independent lazy persistent workers; per-state broker lock, bounded frames, explicit no-replay errors; bounded binary STDIO stream and local inherited destination file handle (separate G worker), no explicit hardened ACL, DPAPI, application response MAC or complete hostile-process isolation |
| 09 | Local regression/security tests and named-pipe runtime tests/latency sample; eight passing GB-scale stream tests (2 GiB+64 B, dual 1 GiB, two data planes, checksum and memory limits); no full four-class deployment gate |
| 10 | Partial: Ed25519 challenge, environment-level TECC, HMAC, nonce replay guard, scoped RWXD, session expiry and revocation checked per Task. No per-Task key calibration, secure key vault, isolated untrusted agents, complete L3 high-risk operation flow or policy update API |
| 11 | Partial: G diagnostic read delivery DD/UD/GT, persistent bounded SQLite queue, 16 logical pool counters (only R payloads), session/TECC/policy partitioning, UD compression, due-time ordering, explicit polling/ACK, duplicate receipt detection and expiry cleanup. Local DD stream supports bounded binary chunks and C++20 handle I/O with optional bounded SPSC ring and stage metrics; UD/GT still use the small queue. No autonomous scheduler, general inter-Task cache, all-permission payload routing, complete log delivery, global dashboard or full DFCS conformance |

Security model: trusted local OS account. Same-user arbitrary programs can access state files or internal APIs. Do not expose to untrusted agents or network clients. Tests validate selected protocol behaviors, not adversarial OS isolation. Remote integration and full multi-source sustained-load benchmarks remain pending. See DDM/v0.1.6-pipeline-tests.txt for current pipeline acceptance; earlier reports are historical. No current full regression assertion without a new run.
