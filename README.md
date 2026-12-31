# blood-hunt

Zero-authority cross-domain DFIR and AppSec correlation engine in pure **Blood `0.0.28`**. Unifies **SARIF 2.1.0** reports (from any scanner) plus native JSON reports from `blood-sbom`, `blood-evtx`, `blood-pcap`, and `blood-yara` into correlated kill-chain alerts, entity-scoped host isolation, chronologically sorted ISO-8601 timelines, deterministic risk scores (`0–100`, Grade `A–F`), Mermaid diagrams, CWE-1236 safe CSV, Markdown briefs, and SARIF 2.1.0 (`properties.tags`, `properties.confidence`, `properties.tools`, `properties.entities`).

- **Core isolation:** `core/` and `wasm/` declare `deps: []`, `caps: []`, `test_caps: []`.
- **Minimal CLI authority:** `cli/` declares `caps: [.Fs, .Stdio, .Env]`.
- **Zero-import WASM32:** [Live offline workbench](https://h4-labs.github.io/blood-hunt/) (`325,782 B`, SHA-256 `1f7d48cb437b26eb98ac834c89ff40a87da1d59fdd2240457f6ca3ffdde0e2a0`) — drop multiple `.json`/`.sarif` reports (incl. `blood-sbom v0.9.1`, `blood-evtx v0.5.0` `EVTX-CORR-001..007`, `blood-pcap v0.5.0` `PCAP-SEC-001..018`, and `blood-yara v0.4.0` `BYARA-001..036`) and switch between Global and Entity-Scoped correlation directly in your browser.
- **Verification:** `blood check`, `blood lint` (`0` findings), `6/6` tests, `--fuzz 2s` (`10,568` cases / `392` edges), `9/9` compile-time capability leak controls, `4/4` formal state-machine models with mutant proofs, and `13/13` stdio MCP checks.

## Correlation Rules (`HUNT-CORR-001..022`)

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

## Quick Start

```bash
blood-hunt correlate sbom.sarif evtx.json pcap.json yara.json --format summary
blood-hunt correlate evtx.json pcap.json yara.json --scope entity --format json
blood-hunt correlate evtx.json pcap.json --exclude-tool blood-pcap --fail-on critical --format summary
blood-hunt correlate sbom.sarif evtx.json pcap.json yara.json --tag kill-chain --format mermaid
blood-hunt tags --format json
blood-hunt verify-models
blood-hunt mcp
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
