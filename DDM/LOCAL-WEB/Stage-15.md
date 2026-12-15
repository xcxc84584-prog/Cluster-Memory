# Stage 15 — Metrics and events

## Local Web integration • Metrics and events

Implementation [055547064a](https://github.com/xcxc84584-prog/Cluster-Memory/commit/055547064a73fa6e87efc431950cad124b4edb99). Follow-up changes are tracked in PR #11.

**Event chain**  TrLog head → bounded SSE → resync → authorized query

**Contract and verification**  Four stream slots, three probes per cycle, fresh session check and reset on future cursor. Export retains existing 4 MiB and 10000 event bound.

**Open evidence**  Head notifications only. Full event retention, streaming export, complete audit persistence and slow-client qualification pending.

**Replay**  `python -m unittest discover -s tests -p "test_trlog*.py"`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `plugins/HTTPGateway/EC/registry.json`
- `plugins/HTTPGateway/Plugin.json`
- `plugins/HTTPGateway/route_manifest.json`
- `plugins/HTTPGateway/runtime.py`
- `plugins/HTTPGateway/tasks/HG_T004.py`
- `plugins/UI/assets/gateway-client.js`
- `plugins/UI/assets/log-manager.js`
- `plugins/UI/assets/log-sync.js`
- `plugins/UI/dist/gateway-client.js`
- `plugins/UI/dist/log-manager.js`
- `plugins/UI/dist/log-sync.js`
- `plugins/UI/dist/manifest.json`
