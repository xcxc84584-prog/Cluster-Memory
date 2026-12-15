# Stage 07 — Shared Gateway Tag/Grammar List
Parent ae30eed7203242fed813ffb132cdb4db85032e7e. Status: UI and adapter submitted; CI pending. Single UI controller, no separate server or import. GET /api/v1/tags and /api/v1/grammars; detail and source preview same gateway. Cursor pagination (25 per page), snapshot token, AND query fields, created/updated/retrieved dates half-open UTC+08:00, server-calculated count, stable sort contract, explicit unavailable and complete retrieval coverage. Source preview checks kind/snapshot/entry/source versions and status; forbidden sources omit metadata/text. No synthetic data in production. D/E current signed environment-specific private index only has declaration/query/get/retrieve; no general authorized inventory or complete successful retrieval metadata. Gateway explicitly NOT_SUPPORTED; no unsigned bypass or direct DB read. Matrix and selection PR8; core integration PR13. Source list first 100 only, additional source paging deferred. Node contract tests and Chromium mocked gateway tests, not real D/E access. No large-scale TB or production readiness claim.

## Global log browsing revision
MainCore log.browse whole authorized local TrLog, fixed upper ID, timestamp/id keyset cursor, bounded page, SQL filters, total/warn/error, 24h bins. UI now uses gateway logs.browse, no full snapshot preload. Head-only polling first page; later pages pinned until manual refresh. Current query and selected IDs retrieved on demand for bounded export. Invalid timestamps shown unknown, trace correlation explicitly not causality. Old API retained. Query may scan/sort full store; no TB performance claim. Tests include >10,000 rows, old-history search, snapshot continuation, invalid cursor, IDs, real Gateway integration, Node and Chromium. CI pending.

CI follow-up: core tests (including 10,026-row query), actual Gateway integration, deterministic build and Node tests passed on 4fa4118 for Windows and Ubuntu. Chromium test used waitForFunction which conflicts with production CSP; replaced with bounded Node-side locator polling, without disabling or changing CSP. Rerun pending.

## Local Web integration • List

Implementation [970206ec38](https://github.com/xcxc84584-prog/Cluster-Memory/commit/970206ec385527a201a9e931772a84ea39526dbd). Follow-up changes are tracked in PR #11.

**Event chain**  ListKind → filter → cursor → detail

**Contract and verification**  UI page/1, selected fixed UTC offset, unavailable legacy fields. Read-only scopes apply.

**Open evidence**  No search inside protected source text. Standalone mounted files excluded.

**Replay**  `node --test tests/ui_stage07.test.mjs`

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
