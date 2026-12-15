# Stage 08 — Matrix

## Local Web integration • Matrix

Implementation [970206ec38](https://github.com/xcxc84584-prog/Cluster-Memory/commit/970206ec385527a201a9e931772a84ea39526dbd). Follow-up changes are tracked in PR #11.

**Event chain**  Query snapshot → heat level → pointer or keyboard → selection dialog

**Contract and verification**  Six fixed bins and unknown state. Reconcile selected IDs within the current bounded private index. Reject stale loads.

**Open evidence**  Cross-page drag and full DOM scale measurements are unverified.

**Replay**  `node tests/ui_stage07_browser.mjs`

[Shared environment, observed results, failure history and remaining gates](Acceptance.md) · [Measured evidence](evidence.json). HTTP diagnostics carry trace, fixed route, status, byte count and elapsed time. Exact per-task VU timings remain incomplete.

### Implementation files

- `plugins/UI/assets/i18n.js`
- `plugins/UI/assets/list-manager.js`
- `plugins/UI/assets/list-model.js`
- `plugins/UI/assets/styles.css`
- `plugins/UI/dist/i18n.js`
- `plugins/UI/dist/list-manager.js`
- `plugins/UI/dist/list-model.js`
- `plugins/UI/dist/manifest.json`
- `plugins/UI/dist/styles.css`
- `tests/ui_stage07.test.mjs`
- `tests/ui_stage07_browser.mjs`
