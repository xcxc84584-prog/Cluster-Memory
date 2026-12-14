# ABC-03 native C locator — development checkpoint
2026-12-13 | 1.0.0-dev-abc03 | focused-tested, not integrated, not released
## Scope
C private C++20 ABI 1: checked 1 TiB splice geometry, byte point mapping, two-bit range projection using origin ID and original byte offset. DIRECT 00/01 identical; PRECISE 10 envelope / 11 survivors. Complete fixture roots with no surviving bytes return RANGE_DELETED/NULL. Incomplete history or historical empty gap returns MAPPING_UNAVAILABLE. Equal contents cannot establish identity. No data/file access, no actual mutation, no permit. C_T001 remains fail closed. C_T002 fixture-only, disabled; CP/VU structure only, TrLog local diagnostic.
## Implementation
plugins/C/native/locator.cpp, build.ps1, cm_c_locator.dll; native_bridge.py; tasks/C_T002.py; tests/test_abc_stage3.py. C manifest backup DDM/baseline-abc-stage3/C-Plugin.json. Manifest SHA256 c9003daac7a9b38d9cee8bf90b7ce196fc87a9ed5dfc7fc0b621ce2bf1840a3c; DLL SHA256 e29d6c2c47c3b4fe071393324dde8407c169159f1ebc5569390a9bbad50d56d5. Existing A/B/F/G/MainCore/CLI and live Linker routing unchanged.
## Evidence
C++20 -O3 -Wall -Wextra -Werror build success. ABC-01+02+03 30/30 PASS, 3.492s unittest time, exit 0 (PS ff70c5b5-8dc8-4bbe-a8aa-f80694362240). Rerun 30/30 3.697s, exit 0 (PS 0bfa1cbb-868b-4ef9-a3d5-3b8f72193f24); raw DDM/ABC-03-focused-tests.txt. 1820 small geometry combinations and point oracle; 200 random edits with up to 4000 historical mode queries; boundary/overflow, empty, deleted vs missing, malformed extents and denial. 1 TiB geometry only, no physical 1 TiB load.
## Limits
Stage algorithm sorts full bounded fixture extent lists (up to 65536 per root) and intersects in O((n+m) log(n+m)+k log k), not final O(log n+k) indexed implementation. Two-pass ABI projection repeats bounded computation. Complete flag is a fixture assertion, not cryptographic proof. F binding/Unicode scalar/CRLF boundary, historical gap affinity, batch splice, durable lineage, stream reconstruction, real permits and authenticated root snapshots are pending. No production trust boundary or actual CRUD. No throughput or whole-system regression claim. UI reserved only.
## Next
ABC-04 FG managed immutable extents, WAL and atomic manifest; integrate authenticated metadata and indexed range planning in later stages. Keep disabled until acceptance.
