# P1-01 — DE metadata admission, first usable declaration slice

Scope: opt-in trusted-local Declaration create/list/revise/deactivate for D/E.
CLI: cm tag declaration {create,list,revise,deactivate} --scope ID --file JSON
(or --stdin); grammar uses the same grammar declaration interface.
Linker/1 MainCore de.declaration, authenticated signed envelope. No raw D/E
process endpoint. No instance or retrieval activation: coordinate results need
separate C/B/G evidence. Existing fixture databases remain separate.

Authority: policy de_beta_enabled=true and pre-provisioned MainCore grant row
(eid, TECC, plugin, scope, policy_version, declaration_rwxd, instance_rwxd).
No grant creation or owner setup command in Agent CLI. Session ceiling,
MainCore policy, grant and required mask intersect; create W, list R,
revise W+D, deactivate D. Metadata scope derived from authenticated eid/TECC
and approved scope, not caller path or session. D/E independently stored.
Instance grant cannot substitute for declaration grant. No execute permission.

EC: MainCore authenticated admission and durable replay reservation ->
MainCore authority writer fence (recheck live session/grant/deadline) ->
Linker registry -> D_T002/E_T002 CP/VU -> declaration AE ->
final VU before plugin commit -> TrLog. No target file data or coordinates.
Hold authority writer lock across bounded plugin action; no plugin callback
may acquire MainCore writer lock independently. Crash between separate DB
commits may leave committed operation with no delivery; operation_id is
client stable and plugin receipt supports idempotent retry with fresh request.
No automatic replay. Separate DBs are not a distributed ACID transaction.
List uses composite (id,revision) cursor, <=8 items/page; 8192 UTF-8 bytes
description, bounded command. No general throughput claim.

DDM: disabled feature, unsigned/bad MAC/replay, wrong scope/plugin, wrong
class, session ceiling, revocation, policy epoch, CRUD/lifecycle, pagination,
idempotency, late expiry rollback, independent stores and CLI path. No
production release without administrator provisioning and target gate.
