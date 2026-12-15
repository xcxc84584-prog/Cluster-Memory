# Stage 17 — Launcher

## Local Web integration • Launcher

Implementation [854f19d48b](https://github.com/xcxc84584-prog/Cluster-Memory/commit/854f19d48b1cf40dbb9132b4691ed894cd2cb1c3). Follow-up changes are tracked in PR #11.

**Event chain**  Windows EXE → bundled Python → cm CLI → supervisor

**Contract and verification**  Unicode CreateProcessW with explicit interpreter. CLIHelp exposes lifecycle commands. Unknown occupied port fails closed.

**Open evidence**  Windows Server CI cannot establish clean Windows 11 or manual browser takeover behavior.

**Replay**  `cm.exe help describe ui`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `cm.py`
- `linker/cli_manifest.py`
- `portable/launcher.cpp`
