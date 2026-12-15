# Stage 13 — Signed browsing

## Local Web integration • Signed browsing

Implementation [1a08cc8e01](https://github.com/xcxc84584-prog/Cluster-Memory/commit/1a08cc8e01eabceecf9bb2bdd09516f8b886c956). Follow-up changes are tracked in PR #11.

**Event chain**  D/E_T003 → MainCore → B policy → C/F/G → final fence

**Contract and verification**  Environment and policy bound snapshot. Verified retrieval success deduplicated by SID, RID and declaration. Preview does not count. Opaque handle and generation verified before publishing text.

**Open evidence**  Managed current byte ranges only. At most 100 source handles per detail. Legacy retrieval history cannot be inferred.

**Replay**  `python -m unittest discover -s tests -p test_agent_e2e_release.py`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `linker/de_index_wire.py`
- `maincore/de_browser.py`
- `maincore/de_index.py`
- `maincore/de_retrieve.py`
- `plugins/HTTPGateway/route_manifest.json`
- `plugins/HTTPGateway/tasks/HG_T002.py`
- `plugins/UI/assets/list-manager.js`
- `plugins/UI/assets/list-model.js`
- `plugins/UI/dist/list-manager.js`
- `plugins/UI/dist/list-model.js`
- `plugins/UI/dist/manifest.json`
- `tests/test_agent_e2e_release.py`
- `tests/ui_stage07_browser.mjs`
