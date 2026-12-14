# Stage 01 — UI foundation / initial implementation
Status: IMPLEMENTED, CI and acceptance pending. Baseline: bb6ab5aae4342fd6e61778824d2dba6f6eeba1fb. Build identity: 0.3.0-dev-stage01; commit SHA is supplied by the enclosing Git commit / PR. No release or main merge.

## Baseline audit
Main at bb6ab5aae4342fd6e61778824d2dba6f6eeba1fb; tree dbe0c302786b3ff6aacc433badcde2fafcdfb73e. Branches at audit: main, integration/release-trlog-01 (3238d428), dev/de-beta-rc1-p0 (d2996b97). Open PR #1 is DE beta integration, not UI; comparison ahead 226/behind 0, no active UI files. Main is authoritative for this PR. README identifies v0.1.6-alpha-win1; component versions are independent. UI-only version is development metadata, not a product release tag.

| Capability | Existing published contract | Stage 01 availability |
|---|---|---|
| A | command.normalize/prepare structural only | Not connected |
| B | b-owner-policy/1 signed descriptor/inspect/replace; managed owner routes | Not connected; no trusted signer or independent OS isolation |
| C | scoped locator and managed retrieval | Not connected |
| D/E | index CRUD/query; index.retrieve managed verified read; list.inspect separate | Not connected; complete listing/count/snapshot contract not verified |
| F/G | storage/coordinate/managed transactions; G space list/mount/unmount | Not connected; no browser path access |
| RDS | staged structural manifest | Not connected |
| MainCore | status, log.list/log.stats/log.config.get | Not connected; no claim of authorized browser log scope or deletion |
| CLIHelp | CLIManifest catalog/descriptor and existing CLI | UI optional static component metadata only |
| Runtime | Windows pipe broker and one-shot Linker | No HTTP or Supervisor |
| UI | new assets.manifest, capabilities.describe | metadata only; no execution authority |

Sources: README.md, linker/cli_manifest.py, linker/__main__.py, common.py, plugins/{A,B,D,E,F,G,RDS,CLIHelp}/Plugin.json, docs/B-OWNER-POLICY-UI.md, docs/DE-PRIVATE-INDEX.md, maincore/trlog_query_task.py, maincore/__main__.py, .github/workflows/release-integration.yml. No core private DB inspection.

## EC / tasks
UI-RESOURCES-01: source audit → registry → pinned TypeScript build → UI_T001 CP(empty request), VU(structural), AE(fixed asset integrity), TrLog(local diagnostic). UI-CAPABILITIES-01: UI_T002 CP/VU → explicit unavailable descriptor → TrLog. No API/MCP or business CLI. Linker one-shot dispatch and optional CLIHelp registration only. No persistent audit claim; MainCore integration later. Brand/theme/navigation are Stage 02–04, and no mock data is in dist.

## Acceptance evidence
| Category | Command / evidence | Result |
|---|---|---|
| General | python -m plugins.UI.build --check | NOT_RUN locally; CI configured |
| General | python -m unittest discover -s tests -p test_ui_stage01.py -v | NOT_RUN locally; CI configured |
| Security | malformed payload/auth, unknown route, digest tampering | NOT_RUN locally; CI configured |
| General / other | existing CLIHelp regression with UI present and removed | NOT_RUN locally; CI configured |
| High load | fixed small asset bounds; no business payload in this stage | NOT_RUN |
| Other | existing Windows/Linux release workflow | pending PR checks |

Local direct Git network access unavailable; source audit and commit via GitHub connector. Compiler available locally (5.8.3) but repository not cloned; do not claim local regression, measured performance, Windows deployment or TB certification. Static hashes are integrity checks, not publisher signatures. Each successful Task reports duration_ms and STRUCTURE_ONLY; failures emit an English local diagnostic. No production capability until later authorized routes and release gates are proven.

## Next stage
Stage 02 design system after build/CI review. Full HTTP/Owner/OS isolation and all W gates remain pending.
