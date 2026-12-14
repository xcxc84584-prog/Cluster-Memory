# Persistent Linker Runtime v0.1.3

## Scope
Windows opt-in foreground broker, independent lazy G and MainCore worker processes. Default legacy one-shot STDIO preserved. No G business logic moved into Linker.

## Contract
- CLI: cm runtime serve / status / stop; status and stop always use named pipe.
- Transport selection: CM_TRANSPORT=oneshot (default) or pipe. Same absolute CM_HOME across callers.
- Frame: UTF-8 JSON (ASCII escaped), max 2 MiB, request_id and trace_id matched. No pickle payload deserialization.
- Named pipe address derived from normalized state directory; per-start 32-byte transport secret in runtime/transport.key; per-state Windows file lock prevents a second broker. The secret is never included in status output.
- Broker -> each independent worker: private framed STDIO. G -> MainCore: via broker, not direct import.
- Worker lazy start; serial processing per target. Concurrent G work can be rejected as RUNTIME_BUSY, without dispatch. MainCore remains available for nested calls.
- No silent replay after timeout/crash. A future request may start a replacement worker; previous request outcome may be unknown.
- Runtime stop requires idle broker; rejects active work. Explicit Ctrl+C or OS termination is not a safe transaction cancellation guarantee.
- Runtime management uses possession of transport key, not G RWXD session; trusted local operator assumption.
- Existing EC/Task VU and log calls remain, no authority cache shortcut.

## EC and Task conformance
Runtime serve/status/stop and routing are infrastructure operations; not yet decomposed into full Cluster Task files. G remains 17 Task files / 14 EC entry points. Runtime controls have CLI and internal protocol, no MCP. All G business operations continue through existing Task runtime.

## Verification
General: PID reuse, separate process IDs, mount/read and deferred delivery.
Security: revoke and R-only restrictions in pipe mode; no implicit fallback.
Other: broker lock, idle-only stop, explicit fallback.
Performance: five repetitions of g format list each mode, median including CLI startup. Initial result in DDM/v0.1.3-runtime-tests.txt. Full regression report in DDM/v0.1.3-windows-tests.txt.
No throughput stress test or OS-level isolation certification. Do not promote to production solely based on these tests.

## Rollback
Stop the broker when idle. Remove CM_TRANSPORT from caller environment (or set oneshot). No registry schema migration in this release. Restore affected files from DDM/baseline-v0.1.2 if required; preserve state and keys. New helper files can remain unused.

## Limits
No DPAPI vault, explicit pipe DACL, authenticated process identity, encrypted payload channel, full OS sandbox, idle worker recycling, autonomous DFCS scheduler, binary data streaming, dynamic plugin installation or full deployment gate. Default pipe ACL and same-account file permissions are relied upon; no guarantee against same-account arbitrary programs. Pipe authentication handshake and connection establishment are not fully deadline-bounded. Long-running broker holds the environment variables inherited at startup; restart to refresh authorized remote credentials. Untrusted agents must not be given direct access to runtime/state files.
