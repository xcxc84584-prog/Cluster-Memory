# Stage 12 — Session

## Local Web integration • Session

Implementation [abdbdbfe96](https://github.com/xcxc84584-prog/Cluster-Memory/commit/abdbdbfe96a161e5491fee07dabc427e936393dd). Follow-up changes are tracked in PR #11.

**Event chain**  Origin and Host → bootstrap → CSRF and cookie → revoke

**Contract and verification**  One successful exchange across eight contenders. Rejected proofs returned 403. Legacy explicit bearer clients remain supported.

**Open evidence**  HTTP loopback only. Hostile local processes and independent security audit remain open.

**Replay**  `python -m unittest discover -s tests -p test_web_preview.py`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `plugins/HTTPGateway/runtime.py`
- `plugins/HTTPGateway/tasks/HG_T001.py`
- `plugins/UI/assets/gateway-client.js`
- `plugins/UI/dist/gateway-client.js`
- `plugins/UI/dist/manifest.json`
