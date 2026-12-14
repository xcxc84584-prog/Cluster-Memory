# P1-02 — ABC reuse and DE permission correction

Do not introduce another permission evaluator in DE. MainCore authenticates
signed requests and derives session/policy ceilings, but B alone evaluates
data policy. Existing raw mask grants lack mode information and must fail
closed until the trusted administrator explicitly re-provisions them.
Do not silently turn a bare mask into _auto.

Declaration grant remains scope-level: use B_T003 for _auto, _allow and
disjoint '+' clauses. PENDING becomes APPROVAL_REQUIRED; no execution
without a future signed approval protocol. B_T006 _agent requires real
Creator/Origin and takeover evidence. The current declaration store lacks
this evidence, so _agent is recognized but denied for Declaration operations.
Do not fabricate an origin or use the caller identity as creator. Raw
source reads use the existing ABC A/B/C/FG pipeline and its real APM.
Absolute resource whitelist evaluation remains in B; no UI whitelist
configuration or agent-controlled policy input is added.

A_T001 will normalize a typed metadata_declaration target using the common
CRUD operation contract; the target has no fabricated five-coordinate or
location code. This is a control-plane command only, not a file. The current
ABC file pipeline rejects it. D/E continue semantic declaration storage
until a real C/FG metadata adapter exists. Normalize once in MainCore via
Linker, bind normalized command to the validated DE payload; no agent
supplied normalized command or authority evidence.

Add a bounded DE managed source READ adapter using A_T001 and the existing
signed MainCore abc.execute route, C precise ranges, B APM, FG snapshot
delivery. Only explicitly supplied byte-gap/fixture binding supported;
never reinterpret unicode-codepoint or other W values as bytes. No
automatic elevation, no target metadata output on denial. Internal
client-side adapter is not a new public retrieval route.
DDM: modes/composites, pending no mutation, raw legacy deny, agent no proof,
A target binding and rejection by file route, actual signed ABC reads and
denial. No instance activation until end-to-end metadata/target gate.
