# blood-hunt

Zero-authority cross-domain DFIR, binary-analysis, AI-agent, and supply-chain correlation platform in pure **Blood `0.0.30`**. Unifies **SARIF 2.1.0** (including **`codeFlows` / `threadFlows` witness chains**), **OCSF 1.3**, **`bloodray-taint/v1`**, and native JSON reports from `blood-sbom`, `bloodray`, `bloodtrap`, `blood-evtx`, `blood-pcap`, `blood-yara`, `bundletrace`, `agentir`, and `agenttap` into correlated kill-chain alerts, **directed multi-entity Attack Graphs with BFS shortest kill-chain paths and iterative Tarjan articulation-point choke-point ranking (`--format attack-graph` / `--format attack-graph-svg`)**, entity-scoped host isolation, chronologically sorted ISO-8601 timelines, deterministic risk scores (`0–100`, Grade `A–F`), SHA-256 chain-of-custody evidence manifests, MITRE ATT&CK kill-chain tactic progression & entity blast-radius ranking (`--format tactics`), MITRE ATT&CK Navigator v4.5 layers (`--format navigator`), auditable rule suppression (`--exclude-rule`), delta baseline gating (`--baseline`), standalone zero-script SVG HTML incident dossiers (with tactic heatmap, Attack Graph, and entity ranking), Mermaid diagrams, CWE-1236 safe CSV, Markdown briefs, JUnit XML (`--format junit`), and SARIF 2.1.0.

- **Core isolation:** `core/` and `wasm/` declare `deps: []`, `caps: []`, `test_caps: []`.
- **Minimal CLI & MCP authority:** `cli/` declares `caps: [.Fs, .Stdio, .Env]`. Zero `.Net`, zero `.Process`, zero `allow_ffi` (verified by `9/9` compile-time `service_wiring` leak controls).
- **Zero-import WASM32 Incident Studio:** [Live offline workbench](https://h4-labs.github.io/blood-hunt/) (`0` host imports, strict CSP, zero external requests) — includes a **one-click 6-tool Demo Incident Case**, interactive clickable **SVG Kill-Chain Attack Graph** (`Tools -> Correlated Chains -> Entities`), **Entity Swimlane Timeline**, **Chain-of-Custody SHA-256 Manifest**, **8-Domain Gate Matrix**, **Matrix Trajectory (`bhunt_matrix_diff`) with one-click Tamper Simulation**, Global vs Entity-Scoped toggle, and direct offline **HTML Dossier** download.
- **Reusable GitHub Action:** drop-in `uses: h4-labs/blood-hunt@v2.15.0` (`action.yml`) with SHA-256 verified binary download, Markdown Step Summary, optional standalone HTML dossier, Attack Graph JSON (`attack-graph`), ATT&CK Navigator v4.5 layer & tactics/blast-radius JSON outputs, JUnit XML (`--format junit`), `--exclude-rule` / `--baseline` delta gating, and `--fail-on` CI gating.
- **Verification (`v2.15.0`):** `blood check --all-errors` (`blood 0.0.30`), `blood lint` (`0/0/0` across `core`/`cli`/`wasm`), `40/40` tests (incl. `bloodtrap` native JSON + SARIF ingest & `HUNT-CORR-040`, `PCAP-SEC-002`/`008`, `EVTX-TAMPER-001..008`, `EVTX-CORR-001`/`004`/`005`, `BYARA-ENTROPY-001`, `HUNT-CORR-039`, in-toto Statement v1 `diff-matrix`/`matrix-verify --format intoto` with strict 64-hex subject digest hygiene, `PCAP-SEC-031..036`, `BSBOM-FFI-008/009`, `BT-WEBMCP-001`, `BT-NATIVELOAD-001`, `HUNT-CORR-038`, source-bound `matrix-verify --source`, real `bundletrace` `schema_version` JSON + multi-line OCSF JSONL ingest, `HUNT-CORR-037`, iterative Tarjan vs naive cut oracle, `GraphDiff`, 8-domain `diff-matrix`, `matrix-diff`, and `matrix-verify` `std.Tape` property tests), `16/16` formal state-machine models with mutant proofs (incl. `source_bound_matrix` and `intoto_statement_v1`), `34/34` streaming stdio MCP `2026-07-28` checks (`15` tools, `40` rules, `HUNT-CORR-001..040`, in-toto Statement v1), reproducible `0`-import `wasm32-unknown-unknown --emit cdylib` build (`0` host imports), `12/12` Node.js `wasm32` runtime tests (incl. `bhunt_diff`, `bhunt_diff_matrix`, `bhunt_matrix_diff`, `bhunt_matrix_verify`, `bhunt_matrix_verify_sources`, and `intoto`), and live weekly 9-tool cross-suite E2E audit (`h4-suite-audit.yml`).

> **Note:** Chain-of-custody SHA-256 digests use pre-alpha Blood `std.crypto.sha256` for provenance and change detection, not cryptographic compliance certification.

## Correlation Rules (`HUNT-CORR-001..040`)

- `HUNT-CORR-001` — Execution + Network C2 Beaconing Chain (`Critical`)
- `HUNT-CORR-002` — Credential Theft + Cleartext Exposure / Exfiltration (`Critical`)
- `HUNT-CORR-003` — Supply-Chain Weakness Coupled With Runtime Alert (`Critical`)
- `HUNT-CORR-004` — Defense Evasion / Log Tamper + Ransomware Indicators (`High`)
- `HUNT-CORR-005` — Network Discovery + Lateral Movement Chain (`High`)
- `HUNT-CORR-006` — Multi-Tool ATT&CK Technique Corroboration (`High`)
- `HUNT-CORR-007` — Multi-Artifact Secret or Token Exposure (`High`)
- `HUNT-CORR-008` — Cryptographic Hygiene & Downgrade Cluster (`Medium`)
- `HUNT-CORR-009` — Execution + Binary/Memory Signature + Network C2 Triad (`Critical`)
- `HUNT-CORR-010` — CI/CD & Cloud Secret Exfiltration Chain (`Critical`)
- `HUNT-CORR-011` — Binary Loader Hijack / Opaque Payload + Execution or C2 Chain (`Critical`)
- `HUNT-CORR-012` — CLR/.NET Mixed-Mode Assembly + Defense Evasion or Execution Chain (`High`)
- `HUNT-CORR-013` — LSASS / AI-Agent Credential Access + Cleartext or C2 Wire Chain (`Critical`)
- `HUNT-CORR-014` — High-Entropy RT_RCDATA / Reflective .NET + Persistence or Execution Chain (`Critical`)
- `HUNT-CORR-015` — OT / IoT / Docker Remote API Exposure + Execution or C2 Chain (`Critical`)
- `HUNT-CORR-016` — Security Control / ETW-AMSI Evasion + Execution or Payload Chain (`Critical`)
- `HUNT-CORR-017` — Browser / Explicit-Credential Theft + Lateral or Exfiltration Chain (`Critical`)
- `HUNT-CORR-018` — PE Binary Hardening Bypass / Unstripped Symbols + Payload or Execution Chain (`High`)
- `HUNT-CORR-019` — External Debuglink / Supply-Chain Anomaly + Defense Evasion or C2 Chain (`High`)
- `HUNT-CORR-020` — Kernel Driver / Fileless Exec + Audit-Policy or Defense Evasion Chain (`Critical`)
- `HUNT-CORR-021` — Unauthenticated Memcached / MongoDB / NTP Control + C2 or Exfiltration Chain (`High`)
- `HUNT-CORR-022` — Token Impersonation / WMI Persistence / GHA OIDC Theft + Credential or C2 Chain (`Critical`)
- `HUNT-CORR-023` — AI-Agent / MCP Guard Violation + Supply-Chain Hook or Secret Leak Chain (`Critical`)
- `HUNT-CORR-024` — ELF `SHT_GNU_HASH` / Mach-O Upward-Lazy Dylib / Binary Hardening Gap + Loader Chain (`High`)
- `HUNT-CORR-025` — Static Binary Taint Flow + Runtime Execution / Persistence / C2 Chain (`Critical`)
- `HUNT-CORR-026` — OT / Container / Datastore Exposure + Supply-Chain or Cloud Secret Compromise (`Critical`)
- `HUNT-CORR-027` — WinRM / DCOM Lateral Movement + Hive Dump or Cleartext Management Chain (`Critical`)
- `HUNT-CORR-028` — Exposed Elasticsearch / Cleartext K8s API + Binary Hijack or Secret Compromise (`Critical`)
- `HUNT-CORR-029` — ADCS / Kerberos Abuse + Encrypted/DGA DNS Egress (`Critical`)
- `HUNT-CORR-030` — Supply-Chain FFI / Install-Hook + RWX or In-Memory Execution (`Critical`)
- `HUNT-CORR-031` — Differential Taint Regression Coupled With Supply-Chain Expansion (`Critical`)
- `HUNT-CORR-032` — Differential Taint or SBOM Regression + Runtime Execution Signal (`Critical`)
- `HUNT-CORR-033` — Differential Endpoint/EVTX + Binary/YARA RWX or Packing Regression (`Critical`)
- `HUNT-CORR-034` — Differential Network/JA4S + Endpoint/Malware Regression (`Critical`)
- `HUNT-CORR-035` — Packaged JS/ASAR/IPC/WebMCP Regression + Cross-Domain Regression (`Critical`)
- `HUNT-CORR-036` — AI-Agent Static/MCP Differential Regression + Cross-Domain Regression (`Critical`)
- `HUNT-CORR-037` — MCP `2026-07-28` Protocol Downgrade or Shared-Cache Secret Exposure Chain (`Critical`)
- `HUNT-CORR-038` — Native Addon / WebMCP Supply-Chain Execution Chain (`Critical`)
- `HUNT-CORR-039` — Cross-Domain Anti-Forensics, Log Tampering & Parser-Defense Evasion (`High`)
- `HUNT-CORR-040` — Blood Runtime-Trap / Unsafe / Soundness Finding + Supply-Chain or Binary Risk (`High`)

## Supported Inputs

- **OASIS SARIF 2.1.0** (any scanner, incl. `blood-sbom`, `bloodray`, `blood-evtx`, `blood-pcap`, `blood-yara`, CodeQL, Semgrep)
- **OCSF 1.3** (`agenttap`, `agentir`)
- **Native JSON schemas:** `blood-sbom-snapshot/v1`, `bloodray-dossier/v1`, `bloodray-audit/v1`, `bloodtrap` (`"tool": "bloodtrap"`, `BTRAP-001..015`), `blood-evtx-report/v1`, `blood-pcap-report/v1` (with full `PCAP-SEC-001..036` enrichment and `tls.ja4s` server fingerprint tag attribution), `blood-yara-report/v1` (`BYARA-001..052`), `bundletrace-report/v1`, `agentir-*`, `agenttap-*`

## Quick Start

```bash
blood-hunt correlate sbom.sarif binary.json evtx.json pcap.json yara.json agent.json --scope entity --format html > dossier.html
blood-hunt correlate evtx.json pcap.json yara.json --scope entity --format custody
blood-hunt correlate evtx.json pcap.json yara.json --scope entity --format navigator > attack-layer.json
blood-hunt correlate evtx.json pcap.json yara.json --scope entity --format tactics > tactics.json
blood-hunt correlate evtx.json pcap.json yara.json --scope entity --format attack-graph > attack-graph.json
blood-hunt correlate evtx.json pcap.json yara.json --scope entity --format attack-graph-svg > attack-graph.svg
blood-hunt diff baseline-attack-graph.json current-attack-graph.json --format svg > attack-graph-diff.svg
blood-hunt diff baseline-report.json current-report.json --format md --fail-on-regression
blood-hunt diff-matrix taint-diff.json sbom-diff.json evtx-diff.json pcap-diff.json yara-diff.json bt-diff.json agentir-diff.json agenttap-diff.json --format sarif --require-all --fail-on-regression > gate-matrix.sarif
blood-hunt diff-matrix taint-diff.json sbom-diff.json evtx-diff.json pcap-diff.json yara-diff.json bt-diff.json agentir-diff.json agenttap-diff.json --format junit --require-all > gate-matrix.junit.xml
blood-hunt diff-matrix taint-diff.json sbom-diff.json evtx-diff.json pcap-diff.json yara-diff.json bt-diff.json agentir-diff.json agenttap-diff.json --format svg --require-all --fail-on-regression > gate-matrix.svg
blood-hunt diff-matrix taint-diff.json sbom-diff.json evtx-diff.json pcap-diff.json yara-diff.json bt-diff.json agentir-diff.json agenttap-diff.json --format intoto --require-all > gate-matrix.intoto.json
blood-hunt matrix-verify gate-matrix.json --source taint-diff.json --source sbom-diff.json --require-sources --format intoto > matrix-receipt.intoto.json
blood-hunt matrix-diff prev-matrix.json curr-matrix.json --format sarif --fail-on-regression > matrix-diff.sarif
blood-hunt matrix-diff prev-matrix.json curr-matrix.json --format svg > matrix-diff.svg
blood-hunt correlate sbom.sarif evtx.json yara.json --exclude-rule BYARA-052 --baseline prev.json --fail-on critical --format summary
blood-hunt correlate evtx.json pcap.json --exclude-tool blood-pcap --fail-on critical --format summary
blood-hunt correlate sbom.sarif evtx.json pcap.json yara.json --tag kill-chain --format mermaid
blood-hunt rules --format json
blood-hunt tags --format json
blood-hunt verify-models
blood-hunt mcp
```

## GitHub Action

```yaml
- uses: h4-labs/blood-hunt@v2.15.0
  with:
    paths: "sbom.sarif evtx.json pcap.json yara.json"
    scope: entity
    format: sarif
    output: blood-hunt.sarif
    html-dossier: incident-dossier.html
    navigator-layer: attack-layer.json
    tactics-report: tactics.json
    attack-graph: attack-graph.json
    fail-on: critical
```

## Read-Only MCP Server (`2026-07-28`, 15 tools)

`hunt_correlate`, `hunt_ingest_summary`, `hunt_custody`, `hunt_navigator`, `hunt_tactics`, `hunt_attack_graph`, `hunt_diff`, `hunt_diff_matrix`, `hunt_matrix_diff`, `hunt_matrix_verify`, `hunt_rules`, `hunt_tags`, `hunt_explain_rule`, `hunt_verify_models`, `hunt_mermaid`.

## License

Apache-2.0. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).

## Cross-Suite Self-Audit

Run `bash examples/suite_audit.sh ./suite-audit-out` to fetch SHA-256-verified releases of `blood-sbom v1.11.0`, `bloodray v9.4.0`, `blood-evtx v0.15.0`, `blood-pcap v0.15.0`, `blood-yara v0.14.0`, `bundletrace v0.20.0`, `agentir v0.16.0`, `agenttap v0.19.0`, and `blood-hunt v2.13.0`, run the correlation dossier, 8-domain `diff-matrix --require-all` gate, source-bound tamper-evident `matrix-verify --source ... --require-sources` receipt (including header-tamper, rehashed-domain-metric forgery, and **in-toto Statement v1** `subject[]` digest checks, exit `3`), real-binary MCP `2026-07-28` E2E proof (`bundletrace` -> `agenttap` multi-line OCSF JSONL -> `agentir reconcile` `wireChainValid=true` -> `blood-hunt HUNT-CORR-037`), and real-binary native-addon/FFI E2E proof (`BT-NATIVELOAD-001` + `BSBOM-FFI-009` -> `HUNT-CORR-038`), and independently validate `matrix.json`, `matrix.sarif`, `matrix.svg`, `matrix.junit.xml`, `matrix.intoto.json`, `matrix-receipt.*`, and `14/14` cross-suite `in-toto Statement v1` attestations (also scheduled weekly in `.github/workflows/h4-suite-audit.yml`).
