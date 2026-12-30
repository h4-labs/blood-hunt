# blood-hunt

Zero-authority cross-domain DFIR and AppSec correlation engine in pure **Blood `0.0.27`**. Unifies **SARIF 2.1.0** reports (from any scanner) plus native JSON reports from `blood-sbom`, `blood-evtx`, `blood-pcap`, and `blood-yara` into correlated kill-chain alerts, entity-scoped host isolation, chronologically sorted ISO-8601 timelines, deterministic risk scores (`0–100`, Grade `A–F`), Mermaid diagrams, CWE-1236 safe CSV, Markdown briefs, and SARIF 2.1.0 (`properties.tags`, `properties.confidence`, `properties.tools`, `properties.entities`).

- **Core isolation:** `core/` and `wasm/` declare `deps: []`, `caps: []`, `test_caps: []`.
- **Minimal CLI authority:** `cli/` declares `caps: [.Fs, .Stdio, .Env]`.
- **Zero-import WASM32:** [Live offline workbench](https://h4-labs.github.io/blood-hunt/) (`320,339 B`, SHA-256 `423e402dbf301df0dbcb51c3f704c9ab3ed2b1a6b8bf3540fadd6b4e85544e9f`) — drop multiple `.json`/`.sarif` reports (incl. `blood-evtx v0.4.0` `correlations` and `blood-pcap v0.4.0` `PCAP-SEC-013..015`) and switch between Global and Entity-Scoped correlation directly in your browser.
- **Verification:** `blood check`, `blood lint` (`0` findings), `5/5` tests, `--fuzz 2s` (`10,615` cases / `391` edges), `9/9` compile-time capability leak controls, `4/4` formal state-machine models with mutant proofs, and `13/13` stdio MCP checks.

## Correlation Rules (`HUNT-CORR-001..009`)

- `HUNT-CORR-001` — Execution + Network C2 Beaconing Chain (`Critical`)
- `HUNT-CORR-002` — Credential Theft + Cleartext Exposure / Exfiltration (`Critical`)
- `HUNT-CORR-003` — Supply-Chain Weakness Coupled With Runtime Alert (`Critical`)
- `HUNT-CORR-004` — Defense Evasion / Log Tamper + Ransomware Indicators (`High`)
- `HUNT-CORR-005` — Network Discovery + Lateral Movement Chain (`High`)
- `HUNT-CORR-006` — Multi-Tool ATT&CK Technique Corroboration (`High`)
- `HUNT-CORR-007` — Multi-Artifact Secret or Token Exposure (`High`)
- `HUNT-CORR-008` — Cryptographic Hygiene & Downgrade Cluster (`Medium`)
- `HUNT-CORR-009` — Execution + Binary/Memory Signature + Network C2 Triad (`Critical`)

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
