# Stage 20 — Release

## Local Web integration • Release

Implementation [1f8278062a](https://github.com/xcxc84584-prog/Cluster-Memory/commit/1f8278062a171a8fca889f91b760e141a0344c3d). Follow-up changes are tracked in PR #11.

**Event chain**  Candidate archive → offline attestation verification → hold

**Contract and verification**  Temporary test key only. Invalid signatures, blocked gates and downgrade rejected. No signing secret in PR.

**Open evidence**  BLOCKED. No release authority, trusted signing service, complete independent evidence or verified release download.

**Replay**  `python -m unittest discover -s tests -p test_web_preview.py`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `README.md`
- `plugins/HTTPGateway/runtime.py`
- `plugins/HTTPGateway/tasks/HG_T001.py`
- `plugins/HTTPGateway/tasks/HG_T003.py`
- `plugins/HTTPGateway/tasks/HG_T005.py`
- `plugins/UI/assets/list-manager.js`
- `plugins/UI/assets/list-model.js`
- `plugins/UI/assets/log-manager.js`
- `plugins/UI/assets/shell.js`
- `plugins/UI/dist/list-manager.js`
- `plugins/UI/dist/list-model.js`
- `plugins/UI/dist/log-manager.js`
- `plugins/UI/dist/manifest.json`
- `plugins/UI/dist/shell.js`
- `portable/probe.py`
- `portable/release_guard.py`
- `portable/smoke.ps1`
- `tests/test_web_preview.py`
- `tests/ui_stage07.test.mjs`
