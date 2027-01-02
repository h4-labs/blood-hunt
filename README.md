# blood-hunt

**Correlate security findings from DFIR, binary analysis, Blood soundness, and AI-agent tools into interactive attack graphs — CLI, MCP, or zero-upload browser studio.**

Zero dependencies, pure Blood `0.0.30`. Accepts SARIF 2.1.0, OCSF 1.3 (incl. JSONL), and native JSON from `blood-sbom`, `bloodray`, `bloodtrap`, `blood-evtx`, `blood-pcap`, `blood-yara`, `bundletrace`, `agentir`, and `agenttap`.

**[Open Browser Studio](https://h4-labs.github.io/blood-hunt/)** · **[Releases](https://github.com/h4-labs/blood-hunt/releases/latest)**

![blood-hunt v2.15.1 browser studio showing 7-tool Tarjan attack graph](docs/studio.png)

## Install in 10 Seconds

```bash
# Linux (x86_64 / arm64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/h4-labs/blood-hunt/main/install.sh | sh

# Homebrew (Linux x86_64 / arm64)
brew install h4-labs/tap/blood-hunt

# Or build from source with Blood 0.0.30
(cd cli && blood build --release -o ../blood-hunt)
```

## Quick Start

```bash
blood-hunt correlate ./reports/*.json --scope entity --format html > incident.html
blood-hunt correlate ./reports/*.json --format attack-graph-svg > graph.svg
blood-hunt diff before-graph.json after-graph.json --format svg > remediation.svg
blood-hunt diff-matrix ./diffs/*.json --require-all --format sarif
blood-hunt mcp                                # 15-tool read-only stdio MCP server
```

## What It Does

- **Cross-Tool Kill Chains:** `40` correlation rules (`HUNT-CORR-001..040`) across `12` ATT&CK stages, with `--scope global|entity` host isolation and normalized binary/host entity matching (`.elf`, `.exe`, `.dll`, `.so`, `.dylib`, `.asar`, `.vsix`, `.evtx`, `.pcap`).
- **Attack Graphs & Choke Points:** directed multi-entity graph with BFS shortest kill-chain path, iterative Tarjan articulation-point choke points, blast-radius reduction, and remediation diffs.
- **Release Gate & Receipts:** `diff-matrix` aggregates differential proofs across up to 8 domains with recomputed anti-forgery verdicts, `matrix-diff` compares releases over time, and `matrix-verify` issues source-bound `in-toto` Statement v1 receipts.
- **Offline Exports:** standalone zero-script HTML dossier, SVG graphs, ATT&CK Navigator v4.5 layers, Mermaid diagrams, SARIF 2.1.0, JUnit XML, formula-safe CSV, and SHA-256 custody manifests.
- **Isolated Core:** `core/` and `wasm/` declare `caps: []` and `deps: []`, enforced by the Blood compiler.

## Limitations

- Correlation quality depends on consistent host/target identifiers across ingested tool reports.
- Prebuilt release archives target Linux `x86_64` and `arm64` (build from source with Blood `0.0.30` on macOS/Windows, or use the browser studio).
- Blood's `std.crypto` is pre-alpha and unaudited; SHA-256 digests are used for integrity checks only.

## License

Apache-2.0
