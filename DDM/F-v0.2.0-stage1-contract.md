# F Plugin — v0.2.0-dev-stage1 DDM contract

Date: 2026-12-13. Additive development checkpoint; root release remains v0.1.6-alpha-win1.

## Delivered
- F1/F2: in-memory immutable versioned function declarations; explicit one-to-one binding per G1 format/version and coordinate convention; no format guessing.
- F3: C++20 ABI 1 native engine for UTF-8, UTF-16LE, UTF-16BE and fixed-word layout; checked unsigned 64-bit arithmetic; strict decoding; both directions. Windows DLL built using the installed GCC toolchain.
- F4: coordinate fields (S,F,L,W,V), caller-supplied immutable resource snapshot, resource and revision comparison, native range/alignment validation.
- F5: structured FError with stage, code, details and recovery action where available.
- Text coordinates: 1-based Unicode scalar values, 0-based byte offsets; CRLF/LF/CR excluded as characters; empty lines have no addressable character; BOM treated as an ordinary code point in this stage; end-of-file not addressable. Fixed format permits a partial final row if word-aligned.
- Text limit 32 MiB per snapshot; validates entire snapshot in O(N) for each request; fixed-format O(1) and needs no source bytes.

## Evidence
Native build exit 0. DLL SHA256: 500bf4b6cfa05038499b5425bd2de4ff6467467ee98fc4c579a77e307b01b6e9.
Dedicated suite: 9/9 passed, 0.021s, Windows Python 3.13.5. Raw output: DDM/v0.2.0-f-stage1-tests.txt.
Tests include UTF-8/16, malformed Unicode, newline and range handling, 8 GiB logical offset in 16 GiB fixed layout, overflow rejection, explicit binding conflicts, revision/resource mismatch. Logical offset test is NOT a physical GB I/O test.

## Reproduce
From ClusterM root:
```powershell
.\plugins\F\native\build.ps1
python -m unittest plugins.F.test_stage1 -v
```

## Limits / next gate
Not registered in Linker or MainCore; cannot be invoked via cm f yet. Snapshot revision and S/F are trusted inputs, not G-verified claims. No cross-plugin authorization delegation, persistent registry/index, batch, DSL, bounded shared cache, parallel workload validation, native GB streaming, or C interface integration. No automatic native fallback. The 32 MiB text snapshot cap is a stage-one limit, not the target architecture. Do not expose this isolated library as an authenticated service. Before integrating, freeze and test G format/resource/stat/revision and bounded read contracts; enforce MainCore delegation and per-Task VU; then implement sparse indexing, batch and persistent registry. Re-run both dedicated and full regression suites before release. No existing G/MainCore/Linker source or user state overwritten. Baseline manifest records selected source hashes; not a full archive.
