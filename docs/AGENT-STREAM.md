# Agent retrieval and writeback candidate

## Windows x64

Use the portable artifact from the PR's **Trusted local preview verification** run after its Windows job passes. Extract the inner ClusterMemory ZIP completely, then run `.\cm.exe ui` or double-click ClusterMemory.exe. The launcher supplies Python, native libraries and state paths. Run `.\cm.exe doctor` and `.\cm.exe stop` for diagnostics and shutdown. GitHub's source ZIP does not contain these binaries. Use a trusted local account. This is unsigned.

Default first boot provides read-only management. For writable deployments provision the Owner and authorized roots before first start using [Local Web](LOCAL-WEB.md) and [managed Owner](MANAGED-OWNER.md). Do not reinitialize existing state. Web proposals still require Owner review. No automatic grants.

## Managed text

Use `cm agent run --stdin` with one JSON object. The following examples assume Owner grants for S/F. Adopting a new origin and granting a write gap remain separate Owner actions. Declare and put D/E entries through the existing [index commands](CLI-AGENT-GUIDE.md). See tests/test_agent_e2e_release.py, test_agent_cli_crud for the complete signed sequence.

~~~json
{"operation":"CREATE","operation_id":"new-1","storage":"S","name":"F","text":"alpha beta"}
~~~

~~~json
{"operation":"READ","operation_id":"read-1","index":"D","query":{"declaration":{"id":"topic","revision":1},"after":"","limit":1},"entry":"entry","item":"text"}
~~~

For E use index E and a query containing key, mode EXACT, after and limit. READ returns base64 data and a pin. Copy the pin into the same selector with a fresh operation_id and operation UPDATE plus text, or DELETE without text. All candidates on the requested page must pass read verification. The client re-reads and compares the selected generation, coordinates, revision, iteration, policy marker and digest before submitting ABC. Index and text are separate transactions. The mutation addresses the pinned text even if the index subsequently moves. Refresh stale entries explicitly. No automatic replay.

Use `cm log --trace-id ID --limit 100` or paste the ID in Log and choose Trace. D/E retrieval reports measured C planning, F traversal, B checks and G reads. A normalizes the mutation. MainCore records resulting revisions. G records external hashes. Logs are local and separate from filesystem commit. Preserve recovery records on unknown outcomes.

## Large local files

Use binary stdin for g native create, replace, patch or c patch. Example in cmd.exe with a mounted folder and approved W policy

~~~bat
cm.exe g native create --id folder --resource large.txt --stdin < input.txt
cm.exe g native revision --id folder --resource large.txt
~~~

Use replace with --expected-sha256 or patch with --expected-sha256, --expected-revision, --offset and --length. Stream descriptors bind size and SHA-256 to a random private spool ID. A 4 MiB copy buffer does not cap total stdin. The JSON inline compatibility route and diagnostic read windows remain bounded. F uses binary search over packed checkpoints. Managed reads use WAL snapshots and reject concurrent FG commits before publication. A conflict requires a new read.

Capacity planning must include spool, staged output, old file and recovery backup. Full-file verification and replacement are linear in bytes, including small patches. Disk, filesystem, session expiry and stream lease (default 1800 seconds) still apply. A lease expiry before publication requires a new authorized attempt. Only input staging is resumable. Publication cannot be resumed or replayed automatically. Managed ABC inline payloads remain capped at 1 MiB. No TB throughput or clean Windows qualification is claimed.

## Basic settings and resumable input

In System settings, preview or download `cluster-memory-agent-activation.md`. Both use the same bundled UTF-8 Markdown without reading local state. The upper gear still controls language and appearance.

For native create, replace and patch, send one binary chunk per CLI invocation. Include the same target, operation, version pins, --resume-size (total input bytes) and --resume-sha256 (full input digest). Set --resume-offset to zero, then the staged response's next_offset. A zero-length input before completion queries the current position. An offset conflict reports the current byte count. Partial data stays under CM_HOME/write-streams and consumes disk until completed or removed offline. The final chunk verifies the entire input and submits one separately authorized mutation. Digest mismatch discards the partial input. After dispatch, inspect the result before any new attempt. This does not checkpoint the filesystem replacement itself.
