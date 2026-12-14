# CLIHelp agent discovery

Independent metadata plugin, available even before initialization. Use `python cm.py` or Windows `cm.cmd`. No discovery command grants authority or executes a listed business command.

```powershell
.\cm.cmd help --json
.\cm.cmd help list --prefix "g native" --limit 20
.\cm.cmd help describe g native read
.\cm.cmd help examples g native read
.\cm.cmd help component D
.\cm.cmd help capabilities
.\cm.cmd help doctor
.\cm.cmd help explain ACCESS_DENIED
.\cm.cmd help history g native read
.\cm.cmd help changes --since 0 --limit 20
```

List pages use next_after, history uses revision after, changes uses next_since. Inspect arguments, mutually exclusive groups, owner, advisory RWXD, requirements and availability before constructing a command. Never infer permission from metadata. The actual VU remains authoritative. ABC is owner-gated beta; A–E have no independent live CLI. F requires oneshot, Windows stream/runtime is platform-specific. Unknown errors may not yet have curated explanations. Do not automatically replay unknown outcomes, bypass owner gates, or reopen revoked sessions.

Observed lifecycle is stored under CM_HOME/clihelp/catalog.sqlite3. Initial observation revision 1; changed descriptor, removal and restoration increment revision. New path = addition, old path = removal; no inferred rename or replacement. Ledger records only versions observed on this installation; it is not a Git history, signed release registry or audit security boundary. Do not share CM_HOME. Parser is introspected from actual build_parser through Linker; ownership annotations and examples are maintained metadata, not automatically proven authorization. Metadata routes explicitly use oneshot (no fallback from business pipe). The Linker CLIManifest adapter reads published Plugin.json files, not component private business data. MainCore logs discovery when initialized; otherwise audit_state reports failure/not initialized.

## Version-aware discovery (release integration 06)
```powershell
.\cm.cmd help snapshot
.\cm.cmd help diff g native read --from 1 --to 2
.\cm.cmd help check g native read --fingerprint SHA256
.\cm.cmd help resolve g native read
.\cm.cmd help errors --prefix SESSION_ --limit 10
```
Snapshot fingerprint and per-command fingerprints are portable across identical installed descriptors; local revision numbers are not. Diff is conservative descriptor comparison, not semantic or ABI certification. Check is advisory, not an atomic execution guard. The release-published linker/cli_migrations.json is empty until a real reviewed migration is introduced; mappings point directly from absent paths to active paths, including on fresh installations. No automatic command rewriting. An invalid mapping or catalog fingerprint rolls back the observed ledger transaction. The snapshot is explicitly unsigned; no release key or trust provisioning yet. No imported remote catalogs. Errors remain curated, not exhaustive. Option abbreviations disabled; missing registered option names may be shown without echoing values.

## External List inspection (release integration 07)
Owner opt-in at new initialization: `cm init --root PATH --external-lists`. Mount a local List through G and bind its format to utf8@1.0.0 through F. `cm d list inspect --id tag --format builtin-local@1.0.0` and `cm e list inspect --id grammar --format builtin-local@1.0.0` use signed R scope, oneshot. Optional --expected-sha256 and --expected-binding pin the observed source and binding. Result is structural inspection only: no active declaration or C target authorization, not actionable. No writeback, new persistent D/E mount registry, source mutation, or index query route. Existing initialized states do not automatically enable this flag. Max 512 KiB input; larger lists require a future streaming contract. Do not use inspection to infer permission to read referenced resources.

## A CRUD preparation (release integration 09)
`cm a prepare --operation READ --operation-id ID --target JSON` builds a structural ABC request. Mutation requires explicit location code; CREATE uses filename target; INSERT and UPDATE require data reference. `--data-file PATH` reads an explicitly selected local input file in the CLI (1 MiB bound), not a mounted resource operation. A computes size/hash/encoding, and returns request plus command fingerprint. `cm a normalize --file REQUEST.json` or --stdin verifies an existing envelope. Pass only the returned request object to `cm abc execute --stdin` if authorized, not the full A response. Preparation does not read target resources, grant permission, or commit. ABC execute is still owner-provisioned beta and requires a valid session and resource APM. Preparation can run pre-init, reports audit_state; execution bridge requires a saved A audit. Logs and canonical diagnostic text are English. No raw payload in new A audit. CLIHelp discovers A commands and shared error codes.

## B owner policy (integration 10)
Owner can provision a separate public key at initialization. The Agent cannot edit the route rules through CLI. If ACCESS_DENIED or APPROVAL_REQUIRED comes from B, inspect the required command and session, then ask the owner to review the exact route in the owner UI integration. No automatic re-enrollment or policy changes. See [owner policy UI contract](B-OWNER-POLICY-UI.md).

## C point locator (integration 11)
Owner opt-in at new initialization: --locator. Mount an authorized local source via G and bind a function via F. On Windows use `cm c calculate --id text --format builtin-local@1.0.0 --coordinate-version unicode-codepoint/1 --address 0`. Reverse: `cm c reverse --id text --format builtin-local@1.0.0 --coordinate-version unicode-codepoint/1 --binding-token TOKEN --coordinate JSON`. The point has S,F,L,W,V; V is the current G metadata-identity revision, not a managed content digest or historical validity proof. Optional --expected-revision and --binding-token pin the expected result. Owner route policy applies to C, F and G. Only a one-use signed F child is issued, nested G requests retain bounded F scope. No mutation permit, no raw text result, no range CRUD or D/E target authorization. Current F integrated text snapshots are limited to 1 MiB and Windows native support. Existing initialized state is unchanged. Inspect CLIHelp for the exact installed contract.

## Managed segment policy (integration 12)
If ABC returns SEGMENT_NOT_AUTHORIZED, use `cm help explain SEGMENT_NOT_AUTHORIZED` and request owner review. A protected managed resource requires full origin coverage and an explicit current-revision gap rule for insertion/update. The Agent cannot modify the rules or assume a new origin is authorized. The existing ABC beta owner provisioning and APM remain required. No local mounted file write API is introduced.

## Managed storage provisioning (integration 13)
An owner can provision isolated managed storage and enroll an environment/resource via signed B managed.* UI routes; see [owner contract](MANAGED-OWNER.md). `cm help capabilities` reports abc_managed_enabled. Agent retains existing cm abc execute interface; no Agent grant mutation or automatic external-origin adoption. Existing beta store is unchanged. Current managed geometry remains byte-gap/fixture, not arbitrary F bindings.

## Managed calibration and private D/E indices (integrations 14–16)
Use `cm c calibrate --storage S --resource F` to obtain managed metadata (R resource grant). For a pinned authorized byte range add --expected-revision V --start 0 --end 4. C returns one-based W byte-gap coordinates, L=1, canonical binding byte-gap/1 + managed-byte@1.0.0. Legacy fixture aliases remain compatible. Calibration is not a mutation grant.
Owner opts into private index management at init with --index-management. Commands: `cm d index declare --stdin`, `cm e index put --file INSTANCE.json`, and corresponding declare/revise/retire/declarations/put/update/delete/get/query. Use help describe for command metadata and the [index contract](DE-PRIVATE-INDEX.md) for JSON fields. D/E records are private to the authenticated environment and plugin. Index matches are only candidates; use separately authorized C/ABC to read actual text. No automatic writeback to external List mounts.
