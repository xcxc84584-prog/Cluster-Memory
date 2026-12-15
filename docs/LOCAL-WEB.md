# Cluster Memory | Trusted-local development preview

Use only on a trusted Windows x64 account with trusted local processes. This unsigned CI preview does not provide hostile-agent isolation. Do not expose its loopback port or run it on a shared untrusted account.

## Quick start

Extract the entire verified archive. Open ClusterMemory.exe or run cm.exe ui. The existing supervisor opens the system browser using a single-use fragment. The normal origin is http://127.0.0.1:8000. If the port is occupied, run cm.exe ui --port 0 to bind a free loopback port. Never paste tokens into issue reports. A new bootstrap replaces the previous browser session when redeemed. Closing the tab keeps the service available.

From a checkout, build native dependencies as in release-integration.yml and install requirements.txt. Use python cm.py in place of cm.exe. The prebuilt UI is checked in.

| Command | Effect |
|---|---|
| cm.exe start | Start the local supervisor without an HTTP listener |
| cm.exe ui | Enable the UI and open a new browser session |
| cm.exe status | Check MainCore using the existing CLI contract |
| cm.exe doctor | Inspect the supervisor and verify the UI manifest |
| cm.exe restart | Drain and restart the supervisor in the prior mode |
| cm.exe stop | Stop the web supervisor and wait for outstanding work |
| cm.exe version | Show the preview version |
| cm.exe help describe ui | Inspect CLI metadata |

## State and permissions

The Windows launcher uses %LOCALAPPDATA%/ClusterMemory/state unless CM_HOME is set. The source CLI retains ~/.cluster-memory. Set an absolute CM_HOME before opening an existing state. Back up the entire stopped state first. Keep the backup private. Never mix identity files from separate states.

Automatic first start initializes a read-only agent without roots or index management. To explicitly provision a new private index, use cm.exe init --index-management before first start in an empty state. Existing policy is never silently expanded. Follow DE-PRIVATE-INDEX.md and MANAGED-OWNER.md in the repository for managed grants and verified byte ranges. Open the intended agent session before starting the supervisor. If it expires, stop, use cm.exe auth open --rwxd 1000 and start again. An old deployment without declaration timestamps cannot supply historical counts. A dash indicates unknown coverage.

Tag and Grammar pages show active private declarations. They exclude standalone mounted documents. Source handles reveal no path. Preview is bounded and requires a current managed range and signed read permissions. Search covers declaration ID, name and description. The browser never gains an Owner key. Permission edits remain drafts. Web mutations, agent revocation, log deletion and updates are unavailable. Web session revocation only ends browser access.

## Recovery

Stop all writers, including separate CLI and named-pipe processes, before copying state. Keep the previous program and matching full-state backup together. On a failure retain both the failed state and the original backup. Test recovery on a separate copy with CM_HOME, then run doctor and status. Never reset or downgrade a live database. The unsigned manifest and SHA256SUMS detect corruption only. No automatic migration, update or rollback is authorized. See the repository release gates before distribution.


### Interrupted runtime and offline backup (2PRD-04)

If doctor reports `recovery-required`, the prior supervisor lost its lease without completing a clean drain. The new supervisor will not discard the marker, reset data or automatically start. Stop and verify **all** writers, including separately started CLI and native pipe processes. Preserve the original state and marker. Inspect a separate copy using the previous compatible binary. Only an authorized operator who has established consistency may archive/remove the original marker and resume. Never remove the lock file to force takeover.

From a development checkout with an absolute CM_HOME, the offline operator utility supports:

```powershell
python -m state_backup backup "D:\PrivateBackups\CM-2026-12-15" --all-writers-stopped
python -m state_backup verify "D:\PrivateBackups\CM-2026-12-15"
```

In the extracted preview, invoke the same module with the bundled runtime/python.exe (set CM_HOME explicitly). This is a maintenance utility, not a new public cm CLI command. Use a new destination on private storage outside the state root. The supervisor lease protects against concurrent supervisor startup but cannot prove independent writers have stopped. The explicit flag is the operator's assertion, not a safety guarantee. The utility copies regular files, verifies source and destination SHA-256 inventory, and excludes transient web-runtime files while recording the interrupted marker status. Empty directories are not included. A failed copy may remain without a valid manifest; do not use it as a recovery source. No automatic restore, migration, or key replacement occurs. Backup contains private keys, session caches and data: protect its directory ACLs, avoid cloud sharing, and never send the manifest or backup to support. Hashes are integrity checks, not publisher or backup authentication. Test a separate copy, not the verified backup itself.

The developer ZIP builder now streams files into a same-directory staging archive, verifies it, and publishes a new file via an exclusive hard link; use a filesystem that supports hard links (e.g. NTFS). It refuses existing archives. SHA256SUMS is written separately, not a transaction with the archive. This is not a safe installer or automatic rollback.
