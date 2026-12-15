# Stage 18 — Portable

## Local Web integration • Portable

Implementation [59ea0e56a3](https://github.com/xcxc84584-prog/Cluster-Memory/commit/59ea0e56a3bcffb74ed796f1ba135940e91da559). Follow-up changes are tracked in PR #11.

**Event chain**  Native engines → pinned interpreter and wheels → package → verify → smoke

**Contract and verification**  Internal preview ZIP with file digests, dependency inventory and SHA256SUMS. State excluded.

**Open evidence**  Unsigned. Exact toolchain and transitive license audit, reversible migrations, trusted updater pending.

**Replay**  `python portable/package.py`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `.github/workflows/web-preview.yml`
- `docs/LOCAL-WEB.md`
- `portable/package.py`
- `portable/smoke.ps1`
