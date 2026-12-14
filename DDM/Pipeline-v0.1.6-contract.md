# C++20 bounded pipeline — v0.1.6-alpha-win1

## Scope and boundaries
G2_T010 AE gains an optional C++20 SPSC (single-producer single-consumer) pipeline, still inside G. No cross-plugin bypass, no user-state reset. CLI/Linker/MainCore remain unchanged except the signed engine field and MainCore default buffer depth. Python and synchronous cpp20 remain available, with python the default.

## Event chain
1. Existing authenticated native.stream request, CP and VU, source mount/range/identity validation, streaming slot admission.
2. G worker invokes DLL ABI cm_copy_pipeline_v1 with already-opened source and destination handles. Producer reads Win32 synchronous ReadFile and hashes chunks in source order. Consumer writes Win32 synchronous WriteFile in FIFO order and invokes authoritative VU callbacks on original calling thread. No Python callback from producer. SHA-256 is sequential across source bytes; no tree-hash substitution.
3. Shared ring depth 2..4, default 3; each slot <=4 MiB. Producer blocks on full ring and consumer waits on empty ring. Stop token wakes producer waiting on full queue. Error, VU denial or failed output interrupts further writes, joins producer and fails the request. Already-read private buffers may remain until function returns; blocking native I/O is not immediately cancellable. No successful trailer or committed destination on failure.
4. Existing final source identity and VU validation, TrLog, then CLI independently rereads destination SHA-256, flushes, verifies length and publishes new file only.

## Interfaces
CLI: cm g native stream --id ID --out NEW_FILE --data-plane handle --engine cpp20-pipeline
MainCore stream_pipeline_buffers: integer 2..4 (default 3); existing chunk, slot, request and checkpoint limits unchanged. Two simultaneous stream slots per state, 12 MiB raw ring per pipeline (24 MiB across two at defaults), excludes process memory and OS cache. No public policy editor; setting remains centrally controlled, not agent CLI override.
DLL ABI version 1 kept backward compatible; additive export cm_copy_pipeline_v1 accepts buffer depth and 8 uint64 metric outputs. No exceptions cross ABI. Same-file rejection, range and size validation, borrowed handles. Explicit pipeline selection requires compatible DLL and fails closed without fallback.
Metrics: read_ns, hash_ns, write_ns, vu_ns, producer_wait_ns, consumer_wait_ns, callbacks, ring_bytes. Nanosecond stage durations overlap and must not be summed as wall time. CLI adds output_flush_seconds and output_verify_seconds. G log records profile. Timing includes observed waiting and OS calls; not pure disk media benchmark.

## Verification
test_pipeline.py creates dense 2 GiB+64 B with distinct sequence number in each 4 MiB block; SHA-256 independent read-back. Tests high offset, zero/unaligned ranges, ring depth 2 and 4, same-run synchronous vs pipeline single and dual streams, callback denial, slot exhaustion, destination protection, live session revocation and old Python handle smoke. Current logs DDM/v0.1.6-pipeline-tests.txt. Compare observed aggregate throughput, not per-worker throughput. No 1 GiB/s claim. Previous 4 GiB synchronous and other suites historical only unless rerun.

## Limits and rollback
This is overlapped execution of two synchronous I/O stages, not IOCP, mmap, parallel SHA-256 of one stream or zero-copy. No new remote native adapters, automatic retry, cancellation of blocked I/O, OS-level security isolation or signed DLL deployment. More threads can reduce throughput on dual-core hardware. Backup DDM/baseline-v0.1.5 includes DLL; revert explicit engine selection or restore files while workers idle. Preserve user state and mounted sources.