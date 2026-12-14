# G C++20 native engine — v0.1.5

## Architecture
Existing CLI/Linker/MainCore/Task boundaries remain. The C++20 DLL is an internal implementation of G2_T010 AE, not an independent plugin or a shortcut around Linker. It is not imported by other plugins. The Python G worker alone owns mount lookup, authorized root resolution, source opening, VU, log emission, and final source identity checks. Native code receives only pre-opened source and destination handles and validated numerical policy values.

## Contract
- CLI: cm g native stream --id ID --out NEW_FILE --data-plane handle --engine cpp20
- Backward compatibility: default engine=python; Python pipe and handle remain available. Explicit C++20 requests fail if DLL unavailable or ABI mismatch; no automatic fallback/replay.
- Linker: unchanged authenticated request envelope, engine field signed with other payload fields, inherited output handle, separate H/T/E control frames. C++20 is limited to handle mode and local regular files.
- ABI v1: cm_native_abi(), cm_copy_v1(source,dest,offset,length,chunk,checkpoint_bytes,checkpoint_ms,callback,context,transferred,digest,os_error). 64-bit handles and byte counts; C calling convention; 32-byte SHA-256; explicit status values. Borrowed handles are never closed by the DLL. Exceptions do not cross ABI.
- Native path: Win32 ReadFile/WriteFile, reusable <=4 MiB buffer, CNG BCrypt SHA-256, exact range bounds, reject same-file source/destination. Synchronous buffered I/O, not IOCP, memory mapping or zero-copy. Callback at configured byte/time boundaries plus completion. Python callback checks authoritative VU and source identity; denial aborts native loop. Python validates the final handle identity and logs before trailer. The CLI independently hashes the temporary output, fsyncs and publishes new file only after success.
- Policy unchanged: 16 GiB configured limit, 2 slots, 4 MiB chunks, 128 MiB / 2 s checkpoint, request lease up to 1800 s. Native bytes are not passed via Python or Base64; Python handles control and independent destination verification.
- CNG provider may use CPU acceleration; no claim of a particular hardware instruction or throughput without measurement.
- Same-account trusted-local threat model unchanged; no OS sandbox, signed DLL deployment, protected ACL, guaranteed cancellation during blocked native I/O, or secure filesystem snapshot. Native DLL is trusted local executable code. Keep build and project files under trusted administrator/operator control.

## Build
PowerShell: .\plugins\G\native\build.ps1
Existing GCC 15.2 x64 UCRT64, C++20, -O3, BCrypt system library. Compiler directory appended only to process-local PATH and restored. No new toolchain installation. Build failure must not silently select Python when native requested. Source backup DDM/baseline-v0.1.4; no user state reset or schema migration.

## DDM acceptance
Dedicated test_native.py: >4 GiB address, zero length, same-file-fixture Python/C++ comparison, full dense 4 GiB+64 bytes, two concurrent 1 GiB exports, checkpoint denial, invalid range/destination and session restrictions. Tests use temporary files, require 12 GiB free. SHA-256 and measured per-G-worker peak working set <128 MiB. Independent post-test read-back hashes excluded from reported stream timing. Report DDM/v0.1.5-native-tests.txt. No assertion of 1 GiB/s or 16 GiB full-file pass without actual measurement. Legacy test suites are separate.
