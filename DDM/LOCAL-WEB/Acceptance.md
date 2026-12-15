# Local Web 07–20 qualification

**Decision: hold v0.4.0 Beta.** PR #11 is an unsigned trusted-local development preview. Base 25300cb. The PRD requires all applicable gates before a Beta claim. Use the [runbook](../../docs/LOCAL-WEB.md) for startup, scope and recovery.

| Gate | Observed evidence | Outstanding |
|---|---|---|
| W01–02 | [CI run 49440794881](https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49440794881) built x64 launchers and ZIP at 31a4ac9, extracted to a Unicode path on Server 2022 and ran CLI smoke without PATH Python | Clean offline Windows 11, long paths, double-click and default browser |
| W03–04 | Local loopback only, headless start, repeated start, restart, preserved identity and stop | Forced crash, unknown instance and hostile IPC qualifications |
| W05 | Existing databases left in place. Additive D/E tables | Migration, interrupted recovery and backup matrix |
| W06 | Linux release integration suite including signed Agent workflow | Windows-only stream and locator cases skipped locally. Check latest CI separately |
| W07 | Signed Tag and Grammar preview returned alpha. Wrong generation returned 409. Repeated previews kept retrieval counts at one | Owner approval, external lists, source search, legacy timestamps |
| W08 | Eight simultaneous bootstrap attempts yielded one success and seven denials. CSRF, host, origin and revoke tests | Independent review and extended pressure tests |
| W09 | Session checks, B policy, CAS regressions, Owner mutations disabled | Separate OS principal and signer, revocation races |
| W10 | Existing DFCS regressions | Crash and power-loss workload |
| W11 | 16 concurrent metrics requests succeeded. Future SSE cursor reset. See generated page timings below | Real TB storage, 1M DOM render, sustained load, fairness and slow consumers |
| W12 | Archive integrity check, unsafe path rejection, offline signature test with ephemeral keys | Production trust, clean deployment, migration, secure rollback |
| W13 | CLIHelp discovery, HTTP trace and English diagnostics | Full persistent task-level correlation, redaction review |

## Reproduction and measurement

On Linux x86_64, Python 3.12.16, Node 24.24.0, TypeScript 5.8.3 and Chromium 138, build the Linux C ABI as in release-integration.yml. Run each of the 25 unittest discovery patterns from that workflow, up to four suites in parallel, with temporary state. The local run counted 111 cases, 109 passed and two Windows-only cases skipped. The [raw summary](evidence.json) gives individual suite times. Other focused suites overlap and should not be added to this count.

- General checks included four UI metadata tests, 11 TrLog tests, 37 Node checks, six browser scripts and the live Gateway browser smoke. Use node --test tests/ui*.test.mjs and node tests/ui_web_live.mjs. On Node 22 use the default-module flag from CI.
- Security and lifecycle checks included four tests in test_web_preview.py in 3.402 seconds. The release guard uses a generated ephemeral key only.
- Pressure tests used node tests/web_scale.mjs. Validation and six-bin classification of generated 25-item pages took 5, 20, 185 and 1993 ms for 1k, 10k, 100k and 1M rows. RSS was sampled after each run. No DOM, DB, disk or TB throughput inference.
- Integration retests corrected a selector that matched a hidden settings notice and removed a CSP-incompatible fallback. A later Stage 06 timeout after dialog close motivated synchronous focus restoration. Three consecutive Stage 06 browser runs and the Stage 07 browser run then passed. CSP stayed enabled.

The Windows CI artifact expires and is for testing only. Its initial run preceded the additional embedded Gateway probe and final UI corrections. Use the latest PR checks for current results. No production tag, signed release or auto-update channel is authorized by this report.

## Follow-up

[Windows package and live browser checks at 1f82780](https://github.com/xcxc84584-prog/Cluster-Memory/actions/runs/49441244330) both succeeded. The Windows job ran portable/probe.py with the extracted interpreter, verified static delivery, exchanged a cookie, checked restricted initialization and revoked access. The hosted artifact wrapper digest was `5a9261248618b929261df795ac28f8590c801b1623db5402e9f3e9fc06f5c9e1`. The SHA256SUMS inside it applies to the inner preview ZIP.

After aligning the health and capability fields with the restricted shell, a local rerun of the four web checks passed in 3.776 s, 11 TrLog checks passed in 1.329 s and the live Chromium check passed. Readiness covers shell probes. Disabled private indexes remain unavailable.

## W12 follow-up — Windows archive namespace

Implementation: [cdeb79c](https://github.com/xcxc84584-prog/Cluster-Memory/commit/cdeb79c6f92a4b4f0b873724374dc8746c547866); regression tests: [1398435](https://github.com/xcxc84584-prog/Cluster-Memory/commit/13984355ce6fcb3857db0d045cec47c3269a985a).

EC: read central directory → validate regular file entries and bounded Windows namespace → decode unique manifest → validate identity and digest syntax → stream SHA-256 verification → return verified metadata or reject. No extraction, permission grant, installation or publication occurs. The verifier rejects Windows device names, illegal characters, trailing spaces/dots, ambiguous case-insensitive directory spellings, file/directory collisions, symlink and reparse metadata, duplicate manifest keys and invalid manifest identity.

Replay: `python -m unittest discover -s tests -p test_web_archive_security.py -v`. Existing preview workflow discovers this file on Linux; Windows packaging invokes the same verifier. CI on the new commits was not yet reported at handoff. The original 499adff CI success must not be treated as evidence for these commits.

W12 remains BLOCKED for formal release: independent Windows filesystem extraction review (including short-name aliases and destination reparse races), signed release provenance, clean offline Windows 11, rollback and recovery are still outstanding. No release authority, keys, gate results, or Owner isolation are implied by this patch.
