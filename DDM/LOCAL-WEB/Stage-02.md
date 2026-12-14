# Stage 02 — shared design system
Status: initial implementation; CI pending. Parent a242369cd2d942a21212114376b7579a12a9673b. Version 0.3.0-dev-stage02. Stage 01 UI-specific CI passed before this work; core baseline was still running. This is a stacked PR against dev/local-web-stage-01; do not merge independently into main.

## Scope and contracts
P02.1 immutable SVG index matrix: 160×160, rotation 45°, 28×28 cells, radius 3, stroke 2, 1/5/7 filled and core 4 highlighted. P02.2 preset order and source palette retained; foreground candidates are adjusted if required for contrast; near the custom mid-luminance transition the surface may equal bg to preserve a valid foreground. P02.3 HSV plane, hue, RGB, HEX, single-base derivation, pointer capture, keyboard, guarded persistence. P02.4 six dictionaries; shared dialog/dropdown/button/icon/state primitives, focus, reduced-motion and a settings-only composition. No fake ready or production dataset.

EC UI-PREFERENCES-01: choose → validate → derive → apply → persist. CP ui-preferences/1; VU fixed locale/theme, RGB/HEX, bool and schema; legacy migration from cluster-memory-ui-v12; AE local design only; TrLog fixed English local preference errors without values. No CLI/MCP/API business operations. Existing UI metadata remains fail-closed. TypeScript composition boundary plus native ES modules copied offline; browser task registry is descriptive, not a core authority grant.

## Tests and acceptance
- Node tests: fixed themes, seven tokens, 216 custom lattice points, contrast on bg/surface, conversions, invalid input, locale parity, legacy migration, storage denial, brand geometry.
- Browser test: 320 px, touch, nine themes, fixed logo, HSV keyboard, RGB extremes, dropdown keyboard, Escape, persisted locale and base after reload; Linux CI Chromium.
- Stage 01 manifest, no external resource, build reproducibility, CLIHelp and core regressions remain enabled.
- All tests are configured, not claimed executed in this report. Hosted CI/browser results, additional browsers, full hover/disabled/semantic contrast and assistive-technology assessment remain open; no WCAG certification.
- Stage 03 loading state machine, Stage 04 sidebar and app shell, and all real data/Owner/Gateway remain out of scope.

## CI follow-up
Run 49352302451 Ubuntu build and all 6 Node tests passed; browser provisioning failed because Playwright 1.52.0 does not support ubuntu26.04-x64. Windows matrix job was cancelled by fail-fast. Pin browser job to ubuntu-24.04 and disable fail-fast; actual browser rerun pending.

Run 49353379495: Windows passed; Ubuntu browser provisioning passed, then browser test timed out waiting for settings. Test-only file allowlist excluded digits in i18n.js. Correct pathname parsing and filename allowlist; rerun pending.
