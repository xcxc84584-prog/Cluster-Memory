# Cluster Memory v0.1.6-alpha-win1
See [Agent CRUD, streamed writes and Windows portable startup](docs/AGENT-STREAM.md) for this candidate.

## Local Web development preview

See the [quick start and recovery guide](docs/LOCAL-WEB.md) and [acceptance matrix](DDM/LOCAL-WEB/Acceptance.md). The development package is unsigned. Permission edits stay local drafts. The full v0.4.0 Beta is blocked.

Local Windows CLI prototype. MainCore and G run in separate processes through the Linker JSON REQ/REP. Trusted local OS account only; NOT a hostile-agent security boundary.

## Agent CLI discovery (release integration branch)
See [CLI agent guide](docs/CLI-AGENT-GUIDE.md). Use `cm help --json`, `cm help describe COMMAND`, `cm help history COMMAND`, and `cm help explain ERROR_CODE` for current metadata. This does not authorize execution.

## Release acceptance (integration branch)
See [release gates](docs/RELEASE-GATES.md) and [private index and retrieval](docs/DE-PRIVATE-INDEX.md). The integration branch is not a Stable release. Only measured CI evidence counts; hosted Windows regression is not a clean Windows 11 deployment or TB-scale certification.

## Dependencies
Python 3.11+, cryptography (Ed25519), Git for Git mounts.
If missing: python -m pip install -r requirements.txt
Optional remote drivers: python -m pip install -r requirements-optional.txt

## PowerShell quick start
```powershell
$env:CM_HOME = Join-Path $PWD '.cm-state'
.\cm.cmd init --root "$PWD" --diagnostic-read
.\cm.cmd auth status
.\cm.cmd g format list
.\cm.cmd g space mount --id demo --source "$PWD\README.md"
.\cm.cmd g native read --id demo --length 128
```
For an existing v0.1.0 state, do not reinitialize or delete data. Explicitly enroll and open a session:
```powershell
.\cm.cmd auth enroll
.\cm.cmd auth open
```
If init succeeds but enrollment fails (e.g. dependency missing), use the same recovery commands.

## Authentication
```powershell
.\cm.cmd auth status
.\cm.cmd auth open --rwxd 1000
.\cm.cmd auth revoke
.\cm.cmd auth open --rwxd 1110
```
Default session lifetime 3600 s; challenge 60 s; request lease 120 s. MainCore owns policy parameters. Existing policy files use compatibility defaults. R-only sessions cannot complete mount operations which modify registry metadata. Source data remains read-only. Revoking a session prevents further use; the enrolled operator can explicitly open another session. Opening a narrower session does not revoke older sessions. Environment revocation (--environment) invalidates all associated sessions and prevents re-enrollment; no reset command yet. Do not revoke the real environment merely to test; tests use temporary state.

Local key and session cache reside under CM_HOME/client. Never commit, upload, disclose or share that directory or MainCore DB. Private key and session secrets currently rely on trusted OS-account filesystem access; no DPAPI/credential vault or cross-user process isolation. Same-account arbitrary code can bypass the prototype, including opening its own session with accessible key. The optional Windows named pipe transport authenticates possession of a local random key; one-shot STDIO and MainCore control calls still assume a trusted local account. This is not per-user ACL hardening or a hostile-process security boundary. TECC is environment-level, not per-Task hardware attestation. HMAC signs G requests only, not responses. Revocation is checked at EC admission and each Task boundary, not during already-running native I/O. No production deployment approval.

## Optional persistent Windows Linker

In PowerShell window A (keep this foreground process running):
```powershell
cd "$HOME\Desktop\ClusterM"
$env:CM_HOME = Join-Path $PWD '.cm-state'
.\cm.cmd runtime serve
```

In window B, use the same absolute CM_HOME:
```powershell
cd "$HOME\Desktop\ClusterM"
$env:CM_HOME = Join-Path $PWD '.cm-state'
$env:CM_TRANSPORT = 'pipe'
.\cm.cmd runtime status
.\cm.cmd g format list
.\cm.cmd runtime stop
Remove-Item Env:CM_TRANSPORT
```

The default is oneshot; pipe failure is explicit and never triggers automatic replay. Status and stop always use the pipe. One broker per state directory; workers start lazily and remain until broker stop. The broker has a local random 32-byte transport key and a 2 MiB frame bound. G and MainCore use independent subprocesses and keep VU checks per Task; only the broker routes between them. Concurrent G requests may receive RUNTIME_BUSY. Stop requires idle runtime; Ctrl+C or forced termination during work is not guaranteed safe. Remote adapter environment variables are inherited when the broker/worker starts; restart the broker to refresh them. No new outbound network service is needed. The named pipe relies on the current OS account, default OS pipe ACLs and access to the state directory; no DPAPI, explicit ACL hardening, encrypted IPC, or untrusted client isolation. Do not share the runtime key or state directory. Autonomous DFCS scheduling remains unimplemented; poll/ACK is unchanged.

## G adapter support
Local file/directory and Git commit snapshots; SQLite and PostgreSQL table enumeration; HTTPS/S3 bounded object reads. Network hosts require explicit authorization. Remote driver/credential integration has not been tested. Native read/list are diagnostic-only and require explicit opt-in. No source write/delete, no arbitrary custom executable adapters.

## GB-scale local binary streaming (Windows)

```powershell
.\cm.cmd g native stream --id demo --out "$PWD\new-copy.bin" --data-plane handle
.\cm.cmd g native stream --id demo --offset 2147483648 --length 64 --out "$PWD\range.bin"
```

Use an existing mount; for directory mounts add --resource relative/path. Destination must be a new file, with an existing parent. The CLI writes a temporary file in that directory and commits only after length and SHA-256 verification and successful worker exit. It never overwrites the destination. Explicit native stream uses a separate binary Linker (G worker remains independent); control calls use the selected CM_TRANSPORT, preferably pipe for lower overhead. --data-plane pipe is the default framed binary transport; --data-plane handle passes the CLI-created temporary file handle through the Linker to G, and re-reads the file for independent checksum verification. G never receives the destination path. Existing JSON native read and DFCS remain unchanged. Source is read-only; destination is a user-requested local CLI export, not G source write.

Default MainCore policy: 16 GiB maximum per transfer, 4 MiB chunks, 2 concurrent streaming slots per state, authorization checkpoint every 128 MiB or 2 seconds at chunk boundaries, max request lease 1800 seconds bounded by session expiry. Checkpoints and completion revalidate authorization. The 16 GiB value is a configured ceiling, not a measured throughput or tested maximum. Source file identity/size/last-write time verified using Windows file handles; not a filesystem snapshot or protection against a malicious same-account writer. No automatic replay or resume. A hard process kill may leave a .part file. Slow blocked pipe I/O can delay checks. No guaranteed timeout for a stalled stream. G worker reports peak working set; this is not total system RSS or disk cache. Binary data is not JSON/Base64 encoded. Streaming currently supports only local regular files; cloud/DB/Git streaming and UD/GT large payloads are not supported. The two-slot bound applies to native streaming, not all other G requests.

DDM/v0.1.4-gib-tests.txt contains the eight-test dedicated result (including non-sparse 2 GiB fixture, high offset, checksum and concurrent transfers). DDM/v0.1.4-gib-initial-failure.txt and DDM/v0.1.4-gib-second-failure.txt record the initial Windows handle identity and final-check failures. Run only with sufficient disk space (8 GiB minimum for fixtures); all test source/output files are temporary.

## C++20 native engine (Windows x64)

```powershell
.\plugins\G\native\build.ps1
.\cm.cmd g native stream --id demo --out "$PWD\native-copy.bin" --data-plane handle --engine cpp20
```

The existing GCC 15.2 UCRT64 compiler is used by default. An alternate installed compiler may be passed with -Compiler. The build uses C++20/O3 and static GCC runtime linkage; system CNG/Win32/UCRT remain required. The build temporarily changes the process-local PATH and restores it. No global configuration changes. Native code is a G-private DLL with ABI v1, invoked only inside the authorized G2_T010 AE. Source and destination handles are borrowed, not path strings. It runs synchronous Win32 ReadFile/WriteFile and CNG SHA-256 with a reusable bounded buffer. At each policy checkpoint it calls the existing VU and file identity checks; the CLI independently verifies the output. Python control plane, source read-only mode, Linker, DFCS and all old transports remain. Default engine is python; explicit cpp20 is supported only with handle transport and fails closed if unavailable. No automatic replay/fallback. No IOCP, mmap, asynchronous pipeline, zero-copy claim, secure DLL signature or 1 GiB/s guarantee. Existing trusted local security model applies.

Native acceptance: python -m unittest discover -s tests -p test_native.py -v. Needs at least 12 GiB free. Current records in DDM/v0.1.5-native-tests.txt, with initial failure preserved separately. See Native-v0.1.5-contract.md. 16 GiB remains a policy ceiling, not a tested maximum.

## C++20 parallel pipeline

```powershell
.\cm.cmd g native stream --id demo --out "$PWD\pipeline-copy.bin" --data-plane handle --engine cpp20-pipeline
```

This explicit optional engine uses a bounded SPSC ring with 2..4 buffers, default 3 x 4 MiB, per stream. The C++20 producer reads and hashes in source order; the calling thread writes in order and invokes VU callbacks. Backpressure prevents unbounded memory growth. Two stream slots remain the default. SHA-256 is unchanged and destination verification is independent. Pipeline stage metrics are nanoseconds, and stages overlap. CLI also reports output_flush_seconds and output_verify_seconds. The engine uses concurrent synchronous I/O stages, not IOCP or memory mapping. No automatic replay/fallback. Python remains the default pending measured superiority. If a VU callback denies, no further output is written by the consumer; a producer blocked in native I/O may finish before the function can return. See DDM/Pipeline-v0.1.6-contract.md and DDM/v0.1.6-pipeline-tests.txt. Run `python -m unittest discover -s tests -p test_pipeline.py -v` with at least 8 GiB free. No full old-suite assertion based on these dedicated results.

## DFCS delivery (native read snapshots)

```powershell
.\cm.cmd g native read --id demo --length 128 --delivery DD
.\cm.cmd g native read --id demo --length 128 --delivery UD --delivery-id read-001
.\cm.cmd g dfcs poll --mode UD --limit 4
.\cm.cmd g dfcs ack --delivery-id read-001
.\cm.cmd g native read --id demo --length 128 --delivery GT --delivery-id read-002 --delay 10
.\cm.cmd g dfcs poll --mode GT
.\cm.cmd g dfcs stats
```

DD returns directly; UD compresses each snapshot losslessly and becomes eligible at the next two-second boundary; GT becomes eligible at the requested delay (seconds). This schedules **delivery of a snapshot read at submission**, not a future source read. Poll explicitly drives delivery; the optional broker does not push deliveries. GT returns one due item at a time in due-time/sequence order; acknowledge before advancing. Repeated poll before acknowledgement returns the same item and increases attempts (at-least-once delivery). UD polls up to four due items without dropping independent records. Acknowledge only after consuming the response. Identical delivery IDs and requests return the existing receipt within the session; a changed request using the same ID fails. The source read itself can repeat before the receipt lookup, so it is not an I/O result cache.

Data is scoped by session ID, TECC, policy version and RWXD. Only diagnostic R (1000) payloads are supported in this version. 16 logical pools are reported; 0000 cannot receive data. A new session cannot retrieve old-session deliveries. Revoked/expired sessions cannot poll or acknowledge. Pending records are retained until acknowledgement or session expiry; expired data is cleared lazily on a later DFCS operation. The expiry policy prevents delivery beyond authorization. The global stored-payload quota is 1 MiB and 256 total records including receipt history. Receipt history is removed lazily after session expiry plus one hour. These are logical queue limits, not physical RAM or SQLite disk limits. SQLite may retain freed pages and is not encrypted. No general cross-plugin data cache, autonomous scheduler, crash recovery for in-flight native I/O, exactly-once effects or full DFCS log delivery yet. MainCore parameters are merged with compatibility defaults for old states. Same-account access to DB/key files remains outside the security boundary.

## Tests
```powershell
python -m unittest discover -s tests -v
```
Previous baseline: DDM/v0.1.3-windows-tests.txt. Current stream tests: DDM/v0.1.4-gib-tests.txt. Current compatibility suite outputs: DDM/v0.1.4-regression-test_*.txt. Read the logs for verified completion; previous tests are not evidence of current-version pass. The tests create and remove only their own temporary fixtures. Earlier 16 MiB read fixture is not GB-scale load testing. Rollback source backup: DDM/baseline-v0.1.5 (previous backups also retained). Preserve state and keys when changing versions.
