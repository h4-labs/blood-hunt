# blood-hunt

Zero-authority cross-domain DFIR and AppSec correlation engine in pure **Blood `0.0.27`**. Unifies **SARIF 2.1.0** reports (from any scanner) plus native JSON reports from `blood-sbom`, `blood-evtx`, `blood-pcap`, and `blood-yara` into correlated kill-chain alerts, deterministic risk scores (`0–100`, Grade `A–F`), Mermaid diagrams, CWE-1236 safe CSV, Markdown briefs, and SARIF 2.1.0 (`properties.tags`).

- **Core isolation:** `core/` and `wasm/` declare `deps: []`, `caps: []`, `test_caps: []`.
- **Minimal CLI authority:** `cli/` declares `caps: [.Fs, .Stdio, .Env]`.
- **Zero-import WASM32:** [Live offline workbench](https://h4-labs.github.io/blood-hunt/) — drop multiple `.json`/`.sarif` reports directly in your browser.

## Correlation Rules (`HUNT-CORR-001..008`)

- `HUNT-CORR-001` — Execution + Network C2 Beaconing Chain (`Critical`)
- `HUNT-CORR-002` — Credential Theft + Cleartext Exposure / Exfiltration (`Critical`)
- `HUNT-CORR-003` — Supply-Chain Weakness Coupled With Runtime Alert (`Critical`)
- `HUNT-CORR-004` — Defense Evasion / Log Tamper + Ransomware Indicators (`High`)
- `HUNT-CORR-005` — Network Discovery + Lateral Movement Chain (`High`)
- `HUNT-CORR-006` — Multi-Tool ATT&CK Technique Corroboration (`High`)
- `HUNT-CORR-007` — Multi-Artifact Secret or Token Exposure (`High`)
- `HUNT-CORR-008` — Cryptographic Hygiene & Downgrade Cluster (`Medium`)

## Quick Start

```bash
blood-hunt correlate sbom.sarif evtx.json pcap.json yara.json --format summary
blood-hunt correlate sbom.sarif evtx.json pcap.json yara.json --tag kill-chain --format mermaid
blood-hunt tags --format json
blood-hunt verify-models
blood-hunt mcp
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
