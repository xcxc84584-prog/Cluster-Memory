# Cluster-Memory release gates — integrations 17–20
No Stable claim from implementation or test submission alone.

| Gate | Required evidence | Scope of this integration |
|---|---|---|
| AG1 mount | G/F public CLI real source mount | Existing end-to-end List mount; external arbitrary writeback not covered |
| AG2 Tag | Persistent D declaration and instance CRUD, query | Regression and end-to-end |
| AG3 Grammar | Persistent E CRUD and four query modes | Regression and end-to-end |
| AG4 retrieval | One D/E query obtains authorized current text | New index.retrieve, bounded current managed ranges only |
| AG5 CRUD | Owner-provisioned five verbs and denial paths | Managed byte-gap engine; arbitrary custom F/G bindings not covered |
| AG6 CLIHelp | CLI command metadata, usable examples and error guidance | New schema-checked D/E examples; complete error producer coverage still open |
| security | Revocation, stale versions, cross-resource denial, replay and races | Scoped regression; independent security audit and hostile OS-account isolation open |
| performance | Actual workload sizes, platform, latency, throughput, peak resources | Small 64 KiB concurrent signed read measurement; not a TB benchmark |
| maintenance | Safe bounded maintenance, audit and repeatability | Inactive reference sweep plus existing DFCS expiry; FG GC promotion and retention open |
| deployment | Fresh Windows 11 installation without preinstalled dependencies; upgrade and rollback | Hosted Windows CI is not a fresh Windows 11 machine; installer validation open |

Run full release-integration.yml on Windows and Ubuntu. Every regression group must pass; distinguish platform skips from tests executed. Concurrent workload emits release-measurement.json only after integrity, CAS and mixed-authority checks pass; CI uploads it per platform. Do not fabricate numerical throughput if artifact unavailable. No approval of arbitrary file writeback, hostile same-account safety, TB-scale, full global English diagnostic coverage or stable release. Owner key custody must remain separate from Agent state.
