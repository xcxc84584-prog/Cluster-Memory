# Stage 16 — Supervisor

## Local Web integration • Supervisor

Implementation [67f578e837](https://github.com/xcxc84584-prog/Cluster-Memory/commit/67f578e83795133038fecda4d2010fd4219d6936). Follow-up changes are tracked in PR #11.

**Event chain**  State lease → optional initialization → core probes → UI → drain

**Contract and verification**  First use without roots. No automatic elevation of existing state. A headless supervisor uses on-demand Linker processes. A second start returns the same run.

**Open evidence**  No hostile-process control channel, full backup or crash migration. Restricted readiness includes disabled capabilities.

**Replay**  `python -m unittest discover -s tests -p test_web_preview.py`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `plugins/HTTPGateway/route_manifest.json`
- `plugins/HTTPGateway/runtime.py`
- `plugins/HTTPGateway/tasks/HG_T001.py`
- `plugins/HTTPGateway/tasks/HG_T002.py`
- `plugins/HTTPGateway/tasks/HG_T005.py`
- `plugins/UI/assets/gateway-client.js`
- `plugins/UI/assets/shell.js`
- `plugins/UI/dist/app.js`
- `plugins/UI/dist/gateway-client.js`
- `plugins/UI/dist/manifest.json`
- `plugins/UI/dist/shell.js`
- `plugins/UI/src/app.ts`
- `web_supervisor.py`
