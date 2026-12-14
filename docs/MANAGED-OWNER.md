# Managed storage owner interface — integration 13
Owner UI uses a separate Ed25519 key; initialize CM with its public key using the existing owner-policy-public-key option. Enroll the environment normally. The owner UI calls B ui.descriptor to obtain state_id and policy_version. All B managed.* calls require a signature over canonical JSON of all fields except signature: contract=managed-owner/1, state_id, expected_policy_version, action, and the action fields below. Agent Session credentials are rejected. No rule editing CLI.

| Action | Additional fields | Result |
|---|---|---|
| bootstrap | max_rwxd | New isolated store and authority key; explicitly permits adding D to previous ceiling; no migration |
| replace | grants | Replace all environment/resource grants; policy generation increments |
| inspect | none | Owner grants and ceiling |
| inventory | S,F,after,limit | Current managed manifest, historical origin metadata page (max 100) |
| adopt | S,F,V,P,origin,start,end,permission | Owner authorization over existing origin interval |
| gap | S,F,V,P,position,permission | Exact current revision insertion permission |

Grant rows: S,F,environment_id,rwxd,can_create. Only enrolled environment, bounded CRUD rights (no X), explicitly W for CREATE. Grants intersect current Session and MainCore ceiling, remain subject to B route/segment and existing APM. New Sessions need no duplicate FG enrollment. A new environment grant is not an origin grant. External bytes are never self-attested as generated. Owner must adopt the relevant origin and explicitly grant an insertion gap when required. Origin adoption and gap updates use managed V/P CAS and commit with G audit; the existing authority fence protects against concurrent policy change. Bootstrap/replace commit with MainCore audit and invalidate prior Sessions. Ordinary policy.get does not expose grant bodies or store ID. No private owner key is stored by this interface.

Agent continues using cm a prepare / cm abc execute, existing byte-gap/fixture binding only; this is a managed engine integration, not proof that arbitrary F/G bindings or local mount writeback are supported. The new store uses the existing managed engine and on-disk schema (including legacy fixture filenames); authority bridge remains in-process. New storage is created only after owner signature; an interrupted bootstrap may leave an inactive directory requiring owner review. No automatic cleanup or legacy migration. Owner inventory provides metadata, not raw text; exact historical origin validity is not yet indicated. Owner graph UI, independent process isolation, full D/E integration, global quotas, TB validation and release are pending.
