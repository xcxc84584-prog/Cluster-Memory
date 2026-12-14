# ABC-04B — persistent weighted extent tree / origin index checkpoint
2026-12-13 | focused-tested fixture, not integrated, not released
## Implemented
F managed_tree.py: immutable content-addressed weighted AVL rope, split/join/splice, byte locate, spans, root-relative rank, explicit audit. F uses injected node port; no direct G import or database open. F managed_origin.py: persisted root-bound reverse-index snapshot with binary search and path/rank validation. G managed_nodes.py: generic content-addressed metadata store, SQLite WAL/FULL, transaction rollback, hash verification, quotas. Separate fixture DB; not authoritative manifest publication. Existing production F/G manifests/routes and data untouched.
## Evidence
Previous separate-worker FG fixture: 43/43 PASS, 6.922s, task 12287821-bc58-45c2-9531-af53f90c2227.
Tree focused: 7/7 PASS, 20.931s, task 4618b274-3be9-45df-8be4-81c5871773a1. 250 random edits checked against origin-byte oracle; old root reopening, empty/bounds, reverse lookup, wrong-root rejection, duplicates, transaction rollback and corruption.
Cumulative ABC-01..04B: 50/50 PASS, 29.555s, exit 0, task e701ae75-c355-4406-8642-1f2cf260cdb7. DDM/ABC-04B-focused-tests.txt. Queue 15ms; shell duration 35011ms.
4096 single-byte leaves: locate 26 get calls; single-byte replacement 303 get calls, 44 put calls, 34 new unique nodes. Counts include repeated calls and intermediate nodes, not disk I/O or latency. No physical TB benchmark.
## Limits
AVL is metadata fixture equivalent, not production B+Tree or native engine. Per-root reverse snapshot rebuild/sort and load are linear or worse, not incremental. Node store session admission scans count/sum; not end-to-end logarithmic. Node port test-only in-process; no authenticated Linker or Task wrapper. Full audit detects duplicate identities, but hot splice relies on trusted fixture identity assignment; no authenticated origin lineage, no cross-version resurrection protection. Index absence is not authoritative proof of historical deletion. Root manifest transaction with the existing blob DB not implemented; do not claim atomic multi-DB publication. Fixture caps: 65536 leaves, 131072 objects, 128MiB stored metadata bodies, 1MiB/object, 4MiB/extent, 64 levels. No final TB capacity or latency claim. No Unicode scalar/CRLF summaries, gap affinity, streaming write, GC, live permits or production security. No full legacy regression.
## Next
ABC-04C: incremental reverse index, relative text summaries, unified root+manifest publication, task/Linker contract and bounded data plane, before ABC-05 authorization integration. Existing 1TiB performance targets remain unchanged.
## Rollback
Additive files only: plugins/F/managed_tree.py, managed_origin.py, plugins/G/managed_nodes.py, tests/test_abc_stage4_tree.py and this stage DDM. Review user changes before removal. No old manifest changes.
