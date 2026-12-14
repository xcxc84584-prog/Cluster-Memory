# G native stream — v0.1.4 design and DDM contract

## Scope
Windows local regular file streams, read-only mounted sources, explicit new local output. G and MainCore remain independent, with communication through Linker. No F implementation or new executable adapter facility.

## EC / Task
- EC operation: G/native.stream, CLI: cm g native stream --id ID [--resource PATH] [--offset N] [--length N] --out NEW_FILE [--data-plane pipe|handle].
- Task G2_T010: CP validates range and transport; VU diagnostic R/1000; AE opens native file, acquires bounded slot, reads fixed-size chunks, transfers and hashes; TrLog records Task and stream performance.
- Stream worker obtains a request-bound grant using MainCore through existing Linker, then revalidates each 128 MiB or 2 seconds at chunk boundaries and before final response. Revocation/expiration and source change cause failure. This is not a secure snapshot or hostile-process isolation.
- Data-plane relay: one-shot linker.stream. Pipe mode uses bounded binary H/D/T/E frames. Handle mode passes an inherited temporary-file output handle through Linker to G, with metadata H/T/E on separate stderr. G does not receive output path. No Base64 bulk payload.
- H: request_id, trace_id, length, offset, chunk_bytes. T: request_id, trace_id, bytes, sha256, timing, worker_peak_rss_bytes, mode, data_plane. E: error code and safe diagnostic. Completion only after successful Task and log flush, then client validates result and commits its new output.
- Client: creates exclusive temporary file in destination directory; never overwrites target; pipe hashes while receiving, handle independently re-reads and hashes output; fsync and successful worker exit before final rename. Error leaves no committed output. Abrupt termination may leave temporary files; no resume or automatic replay.

## Limits owned by MainCore
16 GiB configured max stream length, 4 MiB chunk, 2 slots per state directory, checkpoint 128 MiB or 2 s, request lease up to 1800 s bounded by session expiry. These are defaults, not validated 16 GiB performance guarantees. Worker peak working set is measured per G process and excludes CLI, relay, OS disk cache and other processes. Disk throughput is measured including final commit and CLI verification; independent post-test disk SHA-256 is outside the reported stream elapsed time. Stream slots do not bound all other G requests.

## Tests / promotion
- Full physically written (non-sparse) 2 GiB + 64 B fixture and signed 32-bit boundary offset.
- Complete source and independent output checksum; worker peak working set target <128 MiB.
- Two simultaneous 1 GiB range exports per data-plane mode.
- Range rejection, no overwrite, revoked and insufficient R permission.
- Keep original failing attempts in DDM; no release if mandatory tests fail.
- G-level capacity is separate from 1 GiB/s throughput. No performance claim beyond measured test.
- Existing small JSON read and DFCS tests remain separate; UD/GT large binary queue not implemented.
- Test fixtures are temporary and require at least 8 GiB free. Do not use actual mounted user files for load tests.

## Rollback
Use DDM/baseline-v0.1.3 for prior source files; stream helpers and new tests may remain unused or be removed after review. No source registry migration or destructive state reset. No production security certification. No autonomous scheduling, comprehensive timeout/cancellation, binary remote adapters, general cross-plugin bulk data exchange, or guaranteed physical-disk bandwidth.
