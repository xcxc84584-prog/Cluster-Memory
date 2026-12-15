# UI Plugin — Stage 01
Optional, local static metadata only. No owner session, no HTTP server, no live data. The UI adapter fails closed for every unconnected capability. Do not use the prototype HTML as production data. Browser rendering via the future Gateway (ES modules require an appropriate HTTP origin; file:// is not supported).

## Developer build
Install TypeScript 5.8.3 in the development environment before going offline. Then from the repository root:
```sh
python -m plugins.UI.build
python -m plugins.UI.build --check
python -m unittest discover -s tests -p test_ui_stage01.py -v
```
No npm package download is performed by the build. Production consumes dist only. The checked-in manifest verifies local hashes, not a publisher signature or OS isolation. The production build must be reproduced in CI before acceptance.

Metadata routes are optional one-shot Linker calls with empty payload only; there is no new public HTTP, MCP or business CLI action. Existing CLIHelp component discovery reports UI if installed. Missing UI does not prevent core startup. Stage 11 will implement HTTP static serving; Stage 12+ will authenticate live data access. UI has no direct imports of other plugins, no private state or network access.

## Stage 02 design system
The shared local browser modules live in assets/ and are copied verbatim by the pinned build; app.ts uses design.d.ts as its typed composition boundary. No production dependencies or CDN. The static Stage 02 page exposes only settings controls, not a sidebar or runtime. Browser preferences use a fixed schema/legacy migration and never persist credentials. Brand logo is an immutable offline SVG. Run `node --experimental-default-type=module --test tests/ui_stage02.test.mjs`; browser CI additionally provisions Playwright. No complete WCAG or production security claim.

## Stage 03 loading
The default page starts a Loading V3 view; the current UnavailableAdapter returns NOT_CONNECTED and never supplies Ready. For offline design inspection only, use `/?view=design`. This is not authenticated runtime access. `ui-init/1` is a proposed adapter snapshot/event contract, not a live Linker route. A future authenticated Gateway must provide run identity, bounded snapshot, verified stage progress and explicit Ready, plus authorized subscribe/retry when supported. No automatic replay. Local English lifecycle diagnostics are not durable core TrLog. The animated SVG is generated from the canonical logo during offline build. Run `node --experimental-default-type=module --test tests/ui_stage03.test.mjs` and CI browser regression.

## Stage 04 Sidebar V1.3
The shell replaces the Stage 02 design-only landing view. Open `/?view=design#permission` for explicit offline shell inspection. Normal startup still requires a verified Ready before mounting the shell. Five local allowlisted hash routes, no network or dynamic imports of route names, no core operations. The 18px edge toggles sidebar state through the existing UI-only preference schema; collapsed navigation is inert. Settings uses the existing DialogHost. Initial sidebar follows the supplied V1.3 default (open unless a saved preference says otherwise); the mobile width changes at 420px. Core pages are reserved placeholders. Run `node --experimental-default-type=module --test tests/ui_stage04.test.mjs` and CI browser regression.

## Stage 05 Permission Manager V1.4
Only explicit offline design mode (`/?view=design#permission`) enables a volatile, initially empty permission draft. Enter illustrative Windows absolute paths manually; no filesystem probing, mounting, permissions, persistence of paths, or Owner signing occurs. Normal runtime view displays unavailable until a trusted inventory/Owner bridge exists. Per-bit RWXD modes and mask conversion are draft semantics; current B owner policy supports auto/allow only, not agent or arbitrary inherited file rules. Batch changes preserve each resource's prior effective draft value and preview direct/effective counts. Confirmations mutate only in-memory UI draft. Reload clears it. Stage 14 must define the real signed contract; never forward this draft directly to B.



## Stage 06 shared HTTPGateway
Start `python -m plugins.HTTPGateway --port 8000` from an initialized checkout. The printed one-use bootstrap expires after 60 seconds; exchange for an in-memory one-hour session. UI uses a shared allowlisted adapter. Old UI log_console is a deprecated launcher alias only. Logs use GET /api/v1/logs through Linker/MainCore, no import. The Gateway capability route reports actual transport availability, not global Runtime Ready. D/E list routes explicitly NOT_SUPPORTED pending signed authorized projections. No generic passthrough. Current browser log cache remains bounded at 4 MiB / 10k rows; server-side query/streaming is a separate follow-up. No Owner mutation, no full production security/packaging claim.

## Stage 07 shared Tag/Grammar List
Single controller and versioned cursor page contract, GET /api/v1/tags or /api/v1/grammars; details and source preview use the same Gateway adapter. No local index copy, JSON import, or candidate coordinate reads. Currently Gateway returns NOT_SUPPORTED for these routes because signed environment-scoped D/E inventory, timestamps and successful retrieval aggregates are not yet implemented. Do not map candidate index results to authorized text or invent counts. Matrix PR8. Server-side aggregation and real D/E/FG integration PR13. Date range is UTC+08:00 half-open; configurable timezone deferred.

## Stage 07 global log browsing
The browser uses GET /api/v1/logs/query (MainCore.log.browse), server-side whole-history filters/aggregation, fixed high watermark, timestamp+row-ID keyset pages (25 rows), and first-page lightweight head polling. No total-history browser row/byte ceiling; each reply is bounded. Raw event bodies preserved; invalid time displayed unknown. Trace drilldown queries full related scope, not proof of causal ordering. Select-page semantics explicit; selected IDs survive pagination. Export reads frozen scope on demand, limited to 4 MiB/10,000 events per file, not a browsing limit. Legacy sync API retained. SQL evaluates JSON fields/time per row; exact aggregation/sort may scan large history; TB-latency and unlimited streaming export not claimed. No Owner delete.
