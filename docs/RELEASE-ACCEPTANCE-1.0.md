# Cluster-Memory 1.0 — formal acceptance baseline
User-defined target; not a release declaration. All six agent outcomes and every component gate below are mandatory. Prior 6 major integration items and 11 rules remain applicable. No fixture-only behavior counts as production acceptance.

## Agent outcomes
| ID | Mandatory behavior | Required end-to-end proof |
|---|---|---|
| AG1 | Agent autonomously mounts text | Mount authorized source via G; no access outside granted root; stable source identity, restart recovery, custom format |
| AG2 | Agent autonomously manages retrieval Tag | D create/read/update/delete declaration and instances, explicit scope and versions, persistent List and authorized query |
| AG3 | Agent autonomously manages retrieval grammar | E create/read/update/delete declaration and instances, key/describe relation, scoped query and durable List |
| AG4 | Agent autonomously obtains needed text | D/E candidates -> C coordinate and revision resolution -> B current authorization -> F/G bounded text read; no unverified result exposed as authorized text |
| AG5 | Agent performs text CRUD according to permission | A CLI/JSON contract -> B whitelist and version checks -> C precise five-tuple -> F/G commit with CAS and authority fence; deny unauthorized actions and preserve prior state |
| AG6 | Agent autonomously learns through CLI and error commands | CLIHelp discovery, schema, history, diff, error explanation and safe repair guidance; no hidden grant or blind replay |

## Component gates
A (probe modifier): A1 complete CRUD request/reply CLI and JSON contracts; A2 exact EventChain; A3 complete TrLog; A4 precise errors.
B (verifier): B1 globally applicable absolute whitelist with live authority; B2 implemented owner-only UI interface, no agent CLI for edits; B3 EC/TrLog/precise errors; B4 complete version iteration and data calibration. Absolute means owner-defined exception, not bypass of authentication, revocation, integrity or policy ceiling.
C (locator): C1 full CRUD and five-tuple (S,F,L,W,V) localization with exact bounds and revision; C2 EC/TrLog/precise errors.
D (Tag): D1 persistent Tag List and CRUD with permissions; D2 authorized Tag retrieval; D3 EC/TrLog/precise errors.
E (Grammar): E1 persistent Grammar List and CRUD with permissions; E2 authorized grammar retrieval; E3 EC/TrLog/precise errors.
F (storage logic): F1 custom five-tuple conversion functions and versioned binding; F2 cooperate with C CRUD; F3 EC/TrLog/precise errors.
G (storage space): G1 custom storage file type declarations; G2 cooperate with C CRUD; G3 EC/TrLog/precise errors.

## Error acceptance (all components)
Stable code, plain-language first-principles cause, HTTP status or explicitly advisory equivalent for CLI, precise component/EC/task/phase/field or coordinate when established, request/trace identity, safe remediation; explicit unknown when evidence missing. Never leak raw secrets, absolute private paths, or stack traces. CLIHelp exposes error descriptors. Canonical CLI/JSON error descriptions, causes and remediation are in English; exact Task/field origin is required for final acceptance, not implied by the initial shared contract. UI localization, if provided, is a presentation-only layer. No automatic permission escalation/replay.

## Unified English logging (mandatory)
All system-generated diagnostic text in TrLog, EventChain, audit, HTTP, performance, VU, error and maintenance logs must use English across A–G, MainCore, Linker, CLIHelp and future plugins. Stable machine-readable keys, event names, status values and error codes use English identifiers; canonical reason and remediation messages use clear plain English. Do not translate persisted records or vary canonical messages with UI locale. User-supplied text, resource identifiers and paths must not be translated; record only authorized, necessary, redacted metadata. Never enforce ASCII as a substitute for English or discard an event merely because a user identifier contains Unicode. UI may render localized explanations separately without changing original logs, identifiers or evidence. Final acceptance requires coverage of all registered event and error producers, including imported OS/third-party diagnostics (normalize or safely label rather than expose raw sensitive messages).

## Priority and verification
P0: owner authorization and production A/B/C/F/G write path; persistent D/E CRUD, C/B verified retrieval; global whitelist owner UI contract, calibration, version fences. P1: complete EC/TrLog and errors, independent plugin boundaries, DFCS 16-pool integration, autonomous maintenance. P1 release gate: clean Win11, stress, TB-scale measured scenarios, security review, independent agent end-to-end tests. P2 CLIHelp release signing and compatibility. Stable is blocked until all mandatory gates pass with reproducible evidence. No invented percentage or automatic release.
Baseline cc2e34b57753210cfab4fd67980ed4552a78bbb9, CI 49254594309: both platforms 15 focused regression steps passed; Windows native build succeeded, Linux platform-specific skips. Existing D/E structural inspection is not authorized target retrieval or CRUD. ABC owner-provisioned beta and fixture internals are not a formal general-purpose storage route. F/G supports custom declarative formats/functions under existing constraints, not arbitrary executable plugins.
