# Security Policy

`blood-hunt` ingests untrusted SARIF 2.1.0 and JSON security reports in pure Blood (`0.0.27`):

- **`core/` and `wasm/` declare `deps: []`, `caps: []`:** zero filesystem, network, process, environment, clock, random, or native FFI calls.
- **`cli/` declares `caps: [.Fs, .Stdio, .Env]`** (`.Env` solely for `std.os.args()`), verified by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Bounds & HashDoS protection:** `MAX_INGEST_BYTES=16 MiB`, `MAX_FINDINGS=8192`, keyed `std.SecureMap` (SipHash-1-3) for tag/technique correlation indexes, and CWE-1236 safe CSV output.

Report vulnerabilities privately via GitHub Private Vulnerability Reporting on `h4-labs/blood-hunt`.
