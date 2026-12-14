# Stage 03 — Loading UI V3
Status: implemented initial code; CI pending. Parent 11b968a8c2e8c931164941b574ef4ade1705f21a, UI version 0.3.0-dev-stage03.
PR1 UI/core CI success. PR2 Linux build and 6 Node tests passed; browser provisioning failed on Ubuntu 26.04 with Playwright 1.52.0; separate fix 11b968a pins Ubuntu 24.04 and disables fail-fast. Rerun pending. Stacked on PR2, no main merge.

## Scope
P03.1 Logo anchored to viewport center independently of text; shared SVG geometry generates opacity animation variant in build. Fixed dimensions, responsive short viewport, shared theme and reduced motion. P03.2 ui-init/1 reducer: six weighted stages 15/15/20/18/17/15, per-stage sequence, run identity, progress monotonic, duplicate/stale rejection, terminal failure, 99% ceiling until all verified complete and explicit Ready. P03.3 adapter composition: bounded snapshot, subscription, English error allowlist, conditional retry only if adapter explicitly supports it, new run ID, old callback generation ignored. No timers for fake progress, no browser permission authority, no raw error text. Stage 02 settings retained via explicit offline design view.

EC UI-INITIALIZATION-01: connect → validate snapshot → apply verified events → display → explicit ready/failure. CP ui-init/1 proposal (not currently mapped to core), VU run ID/sequence/schema/verified checks, AE UI-only, TrLog English local lifecycle and elapsed ms. No durable core log, actual runtime startup, authenticated SSE or Owner flow; current adapter returns NOT_CONNECTED. Future Gateway must enforce all authentication/authorization. No automatic mount or CRUD retry.

## Tests
- Node: weighting, concurrent stage sequence, duplicate/stale run, failure, reset, schema bounds, invalid numeric values, canonical SVG geometry/reduced motion.
- Chromium CI: 320×680, 680×320, 1280×800; actual unavailable error with zero progress/no Retry, injected test-only event adapter, logo center unaffected by 15%/failure status, premature Ready ignored, 99% before final Ready. Test adapters not shipped.
- PR2 browser regression explicitly requests offline design view; core and resource verification remain enabled.
- Tests configured; not yet run on the submitted commit. No claim of live initialization integration or Windows clean deployment. Full retry transport and trusted backend event source deferred to stages 11/12/16.

Follow-up: PR2 Windows succeeded; Ubuntu browser harness timed out because its filename regex rejected i18n.js. Both test-only servers now parse pathname (including explicit design preview query) and accept digits. No runtime routes changed. Rerun pending.
