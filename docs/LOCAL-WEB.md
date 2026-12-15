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

Tag and Grammar pages show active private declarations. They exclude standalone mounted documents. Source handles reveal no path. Preview is bounded and requires a current managed range and signed read permissions. Search covers declaration ID, name and description. The browser never gains an Owner key. Permission edits remain drafts. Web Owner/text mutations, agent revocation, log deletion and updates are unavailable. Optional trusted-local mount registration is described below. Web session revocation only ends browser access.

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


### Optional local mount registration (5.6 stage 01)

The default startup remains read-only. In a trusted local Windows account, an operator may explicitly enable file/directory registration in Permission Manager V1.4. This uses the **same G registry and signed session as the CLI**, not a new policy grant. Existing allowed roots are never expanded. No source file is copied, edited or deleted; no network adapter, credential, arbitrary target or operation is accepted by the browser routes. The ordinary system status API remains masked. The separate opt-in cookie-only management tree exposes local registered paths to the trusted operator. Directory expansion uses the existing diagnostic-read G permission; without it the tree cannot enumerate children. Input paths are absolute local paths.

If you already have an initialized state with authorized roots, stop the supervisor in that state, open a RWX session, set the process environment flag, then launch the UI:

```powershell
.\cm.exe stop
.\cm.exe auth open --rwxd 1110
$env:CM_WEB_MOUNT_ADMIN = '1'
.\cm.exe ui
```

For a fresh development/preview state (only if the selected directory is new), specify a dedicated root, e.g.:

```powershell
$env:CM_HOME = 'D:\ClusterMemory-TestState'
.\cm.exe init --root 'D:\AuthorizedDocuments' --diagnostic-read
.\cm.exe auth open --rwxd 1110
$env:CM_WEB_MOUNT_ADMIN = '1'
.\cm.exe ui
```

The root must already exist. If the default double-click startup initialized a state without allowed roots, do not reset it or overwrite it: use a separate explicitly provisioned state. To disable mount administration, stop the supervisor, remove the environment flag, and restart it. The flag is captured when the Gateway starts and never grants RWXD, Owner permissions or a new root. A new CLI session requires restarting the supervisor to pin it. The original Permission Manager toolbar and application dialogs are reused. Batch unmount validates every registration snapshot and deletes registrations in one G transaction (maximum 64), never deletes source files. Child-only unmount is unavailable. The live permission editor now supports signed external-read review when an Owner key is provisioned (see below). System Settings > Spaces remains read-only. Browser actions require same-origin cookie plus CSRF proof. Recheck the list before retrying an uncertain operation; no automatic retry occurs.

Equivalent CLI operations (the CLI does not need the web opt-in flag):

```powershell
.\cm.exe g space mount --id notes --source 'D:\AuthorizedDocuments\notes.md'
.\cm.exe g space list
.\cm.exe g space unmount --id notes
```

Only the registration is removed by unmount. An ID refers to the currently registered item; avoid concurrent reuse of an ID. G rechecks authorization immediately before the registry commit; MainCore and G are still separate databases, so this is not a cross-database atomic revocation guarantee. Trusted-local mode does not provide hostile same-account filesystem isolation or a trusted Owner approval UI. External writeback and protected Owner operations remain disabled.


### Owner-reviewed external read policy (5.6 stage 03)

Development increment, not the existing downloadable preview. An Owner Ed25519 public key must already have been provisioned at initialization via `--owner-policy-public-key`. Keep its private key separate from the Agent environment key and app/state directories. Do not initialize over existing state. Configure only dedicated authorized roots.

1. Start the explicitly opted-in management UI with an RWX session, as described above. An initial legacy state has no external path policy. Registered resources show unavailable until the first signed replacement.
2. Click the existing Permission Manager code; choose R_auto, R_allow, or deny. W/X/D, ALL and Agent mode remain disabled for external files. Batch selection preserves each selected resource's R bit on keep. Restore inheritance removes selected explicit rules. Prepare Owner review and copy the proposal.
3. In a separate trusted desktop process, launch the candidate `OwnerReview.exe` (or development `python -m plugins.OwnerBroker.external_review`) with the intended CM_HOME. Paste proposal, select the matching 32-byte raw Owner private key, and inspect the entire before/after replacement. Approve explicitly before expiry. No browser request can sign or commit. The new candidate bundles Tcl/Tk and the Owner launcher; the previously published ZIP does not. Actual desktop operation on a clean Windows 11 client is still unqualified.
4. Successful signed B commit increments policy version and invalidates existing sessions. Reopen the required Agent session and restart the supervisor to refresh the pinned session and rules.

An enabled policy is path-based, opt-in, local-only and restrictive. Empty rule list denies all external content reads. Closest matching folder supplies default; an exact file or child-folder rule replaces it. Rules require existing canonical authorized paths; paths are not inode identities, and changing a file at the same canonical path may reuse the rule. Hard-linked files are denied when this policy is enabled. Existing route/session/diagnostic/root and OS restrictions still apply. R_allow returns APPROVAL_REQUIRED and supports one-shot approval only for direct immediate G native.read DD; other routes remain denied. Uncovered, denied or approval-needed directory children are hidden from the signed agent listing, so it is not a complete Owner inventory. The browser lists configured B read rules, NOT proof of OS access. Registry metadata remains available to authorized management routes; local policy paths travel in the G admission context. Do not treat this as hostile same-account isolation. Alias/reparse races, all retained caches and cross-process revocation are not independently qualified. See the later increment 06 below for the bounded writeback candidate.


### One-time external read review (5.6 increment 04)

Use an Owner-signed R_allow policy on the exact canonical resource (or inherited folder rule), then open the appropriate Agent session. Example:

```powershell
.\cm.exe g native read --id notes --offset 0 --length 128 --delivery DD
```

A direct eligible request returns APPROVAL_REQUIRED and a review ID without file bytes. The Owner opens the separate OwnerReview.exe window, chooses Pending read approvals, loads the provisioned Owner key, refreshes, selects the exact review, examines the canonical path, session fingerprint, range, file metadata, and expiry, then explicitly approves once or denies. Retry the IDENTICAL command from the SAME Session before the 120-second deadline. No session reopen or policy replacement is needed for a single read approval. Only the next identical read may consume the approval; a second read creates a new pending request. No automatic replay, no approval token passed to the Agent. Changing the payload, session, path, policy version or file metadata requires fresh review. A denied request is denied until its review expires. No data is returned before consumption; consumption is irreversible even if the read fails.

The new executable starts a separate GUI process in the existing local principal. It is NOT an independent OS security boundary or a trusted isolated signer. Keys remain operator-provisioned, never copied into the ZIP, browser, logs or Agent commands. An actual Windows GUI confirmation and clean-client test are still required. Runtime CI checks launcher presence and the extracted Tcl import/runtime only. R_allow currently does not grant directory enumeration, deferred DFCS UD/GT, F/G streaming, D/E snapshots or CRUD. The later 5.6 increment 06 below introduces bounded external W/D and Agent provenance. File metadata is a change detector rather than immutable content proof; hostile same-account races and already disclosed bytes are outside the guarantee. Do not expose the local preview to untrusted agents or other accounts.


### External file writeback and Agent provenance (increment 06 candidate)

The ordinary G adapter registration remains read-only. These separate direct signed G operations require an enabled Owner-signed external policy, appropriate session bits and the exact mounted local file. They never imply a general writable mount. OwnerReview must approve policy proposals first; after policy replacement reopen the session and restart the Gateway. A signed external D_auto or D_agent rule permits requesting D in a new session solely for G native.delete; the original MainCore global max_rwxd is unchanged. W/D_allow and X remain unsupported. The V1.4 panel retains all controls, but disables unsupported combinations and ALL.

```powershell
.\cm.exe g native revision --id docs --resource notes.txt
Get-Content -Raw -Encoding UTF8 .\new-content.txt | .\cm.exe g native create --id docs --resource new.txt --stdin
Get-Content -Raw -Encoding UTF8 .\new-content.txt | .\cm.exe g native replace --id docs --resource notes.txt --expected-sha256 <current-sha256> --stdin
.\cm.exe g native delete --id docs --resource notes.txt --expected-sha256 <current-sha256>
```

Use binary stdin when exact bytes are required; PowerShell text pipelines may transform encoding/newlines. Revision requires R; mutation requires W or D and expected current content SHA-256 (except exclusive CREATE). The file and supplied content are bounded to 65,536 bytes. R_agent, W_agent and D_agent require G-created provenance for the authenticated environment, same file identity and full content digest, except W_agent can create a new, previously nonexistent file inside its authorized folder. Existing, externally imported, externally changed, copied or hard-linked files cannot acquire provenance by claiming a flag. Reopen with the same enrolled environment to preserve provenance across sessions. Increment 07 below extends R_agent to bounded F/G and D/E external List snapshots; streaming remains unavailable. The ordinary R_auto D/E routes retain their existing policy checks.

CREATE publishes without overwrite; REPLACE performs a content CAS and same-volume replacement (Windows ReplaceFileW, POSIX replace with backup). DELETE is recoverable quarantine, not permanent purge; no directory recursion. Internal .cm-writeback-* paths are denied through G. The recovery directory contains intent, previous.bin for replacement/deletion, and a filesystem-committed marker when confirmed; preserve it on failure. Do not blindly retry OUTCOME_UNKNOWN. Manual trusted local recovery is required; there is no automatic restore/recovery scanner or retention policy. Filesystem commit and SQLite provenance/authority are not a single atomic transaction. Cooperative G operations serialize, but an external OS process or policy revocation can race final checks. NTFS ACL/reparse/shortname races, power loss, disk quota, OS isolation, and actual Win11 GUI acceptance are not independently qualified. Use only dedicated trusted local roots; not a hostile-agent sandbox.


### Revision-pinned range writeback and coordinate client (increment 07)

`g native revision` now returns both content SHA-256 and a source revision. The new bounded `g native patch` requires both pins, a zero-based byte offset and a byte length. The range is half-open [offset, offset+length). Zero length inserts, empty stdin removes the selected bytes, and other content replaces the range; file-level D is still required for removing an entire file through native.delete. W authorizes editing file content, not file removal. Existing 64 KiB limits apply to original and resulting files. Exact byte stdin is required; text pipelines may transform encoding. The source file remains unchanged on precommit rejection.

```powershell
.\cm.exe g native revision --id docs --resource notes.txt
.\cm.exe help describe g native patch
.\cm.exe help describe c patch
```

The Windows-only `c patch` CLI client accepts two JSON five-element coordinates (S,F,L,W,V), explicit F format, coordinate convention, current binding token and expected content SHA-256. Both coordinates must refer to the same resource and V. It resolves both existing points through signed C locate.reverse / F / G, then requests a separately signed G native.patch in the same Session and trace. C's READ_VERIFIED result is geometry only; G independently checks W, provenance, content SHA, source V and range. No new C mutation authority. The exclusive end coordinate must name an existing point; for EOF append or binary ranges use native.patch with the correct byte offset. Coordinate translation and final write are separate transactions; no claim of atomic F-binding and filesystem commit. On Windows the revision formula matches the existing F/G metadata revision. Non-Windows bounded native revision is a distinct local scheme; C locator is not portable to Linux in this increment.

R_agent is enabled for bounded resource.snapshot and de.snapshot reads. G verifies the authenticated environment, file identity and digest again before returning bytes/metadata. Agent streaming, F paged index build on R_agent, and unbounded reads remain unavailable. Permission Manager displays verified / unverified / not checked / conditional provenance for Agent rules, snapshot only, at most 32 additional file checks per tree response. A folder is not an Agent-owned file.

Successful native mutations report the resulting revision (null for quarantine) and index_status=REVALIDATION_REQUIRED; this is an explicit instruction, not proof that any D/E index was rewritten. The existing F paged index key includes source revision and binding, so a new revision cannot reuse a complete old-revision index. Existing D/E external List inspection checks the List's source SHA and rechecks its F binding; stale source pins are rejected. That structural inspection still returns target_identity=NOT_VERIFIED. The managed D/E private index uses a separate store and coordinate namespace. Do not silently relabel or delete its records or claim external target verification based on matching S/F names. Actual external target-range retrieval and transactional reindexing remain pending. Same-account hostile filesystem races and cross-DB/FS atomicity remain unqualified. No automatic replay after an uncertain outcome.


### External List query / target retrieval / explicit reindex (increment 08 candidate)

These are CLI compositions over separately authenticated D/E inspection, C/F geometry and G read/write. They are not new managed D/E index routes or Web mutation endpoints.

```powershell
.\cm.exe help describe d list query
.\cm.exe help describe d list retrieve
.\cm.exe help describe e list reindex
.\cm.exe help describe g native range
```

- `d/e list query`: explicit mounted external List, format and JSON key (Tag declaration or Grammar element), exact/matching mode and page limit 1..32. Return structural candidates, NOT_VERIFIED, not actionable. For continuation provide both prior List SHA and F binding token. The List's declaration authority is NOT_EVALUATED; no declaration is implicitly approved by a local file.
- `d/e list retrieve`: select one instance ID and data ID with an explicit coordinate range, mount ID/resource of the target, target format/convention/binding/V/SHA, and List SHA/binding. Windows C/F must reverse both existing endpoints; G native.range independently checks current V+SHA, source read authorization and provenance, reads only the exact bounded bytes, and returns base64 and digest. Reinspect pinned List and target before CLI returns. No mutation authority. Stale target V fails; no silent relocation.
- `d/e list reindex`: same List and target pins, plus explicitly chosen new start/end byte offsets and expected SHA-256 of that range. C calculates new coordinates, G verifies selected content, and then a separately authorized W transaction replaces the List bytes using both current List source revision and SHA. Only the selected DataID changes; if a Grammar key equals that exact previous element, it changes in the same CAS. Other coordinates and keys are never guessed or moved. Subsequent retrieval must use fresh List pins. Target and List must be distinct. Byte-identical content is conservatively rejected for reindex.
- G native.range works with bounded local revisions on Windows/Linux, requires diagnostic R, respects max_read_bytes and 64 KiB original file limit; no deferred delivery or R_allow expansion. R_agent uses exact verified sample.
- Target coordinate retrieval and reindex are Windows-only because the existing C/F native engine is Windows-only. Both endpoints must name existing points (no EOF endpoint yet). No complete automatic reindex scan, no external List registration in V1.1 UI, no new private index retrieval counters, no durable cross-file snapshot/transaction. CLI orchestration retains separate authority boundaries: an intervening file or binding change can invalidate the new index; subsequent retrieval fails closed on stale pins. No hostile OS writer isolation or formal release qualification.


### External List UI (increment 09 candidate)

The Tag / Grammar V1.1 page now includes a source selector. Managed private declarations remain the default. To inspect an external List, select Open external List, enter a mounted storage ID, relative List resource (empty for a single-file mount), and current UTF-8 format reference. The optional mount picker uses existing masked G space.list. The owner must already have enabled external List inspection and the required binding; the web session uses the pinned authenticated Agent. No external List registration or authority is inferred from a filename.

The same list/matrix and selection dialogs show 25 external instances per page, with search by instance/declaration ID. External creator, dates and retrieval counts are unknown; date/Agent filter and count sorting are disabled in this source mode. Matrix cells have unknown heat, not fabricated zero retrievals. Source SHA-256 and F binding pin continuation and detail, and changed List pins reject and clear stale views. External instance counts are not managed declaration counts.

In details, each DataID exposes its untrusted coordinate selector. On Windows, provide the explicit relative target resource (S is taken from the selected coordinate), then request a verified read. C/F verifies F, V and both existing endpoints; G reads the exact pinned sample. Same UTF-8 binding as the List is required in this UI increment. The displayed result is a snapshot, not an execution grant or global validity claim. Changed revision, unavailable source, denied policy and unsupported platform are not valid results. No durable retrieval counters are incremented.

For a stale or intentionally changed coordinate range, specify new start/end byte offsets, then Prepare reindex. The read-only Gateway computes the range proof using the existing C/F/G and List pins, returns a JSON CLI handoff (command and parameters), and never writes. The Agent reviews the proposed bytes and uses the existing d/e list reindex CLI with the supplied pins, under its own W authority. The proposal is not executable by the browser and carries no signer or bearer permit. Refresh after any successful external write; old List pins fail. No background scan, auto-rebuild, durable external registry/counts, independent OS isolation or formal release acceptance in this increment.
