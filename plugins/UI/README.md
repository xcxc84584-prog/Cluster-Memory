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


## Stage 06 Log Manager — live local read-only sync
Run from the initialized local principal's repository checkout: `python -m plugins.UI.log_console --port 8000`. Open the printed private session URL. The bearer is moved from the URL fragment into memory and removed from browser history; reload requires opening the printed URL again. The console binds only 127.0.0.1, permits exactly the fixed read-only sync route, checks Origin/Host and bearer, uses Linker/MainCore, and never exposes a general command route. No import input or synthetic records. Static design preview has no log data. The regular loading lifecycle remains unchanged; this explicit console does not certify all runtime tasks ready. Initial snapshot pulls all pages to a fixed high-water mark, then polls incremental records every 3 s. Pause/manual refresh, original JSON, filters, event chain and export remain. Legacy events use storage IDs for UI selection; raw event bodies unchanged; trace_id fallback is correlation, not proof of causality. Browser limits 10,000 events / 4 MiB (includes envelope); overflow fails visibly without incomplete results. No full-history streaming beyond those limits, no durable browser cache, no Owner delete, no arbitrary-message redaction guarantee, no hostile same-account isolation. Only open/export logs authorized for the local user. General Gateway and production isolation remain later stages.
