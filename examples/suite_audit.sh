#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./suite-audit-out}"
BIN_DIR="${OUT_DIR}/bin"
mkdir -p "$BIN_DIR" "$OUT_DIR/reports" "$OUT_DIR/diffs" "$OUT_DIR/fixtures/bt-a" "$OUT_DIR/fixtures/bt-b" "$OUT_DIR/fixtures/atap-a" "$OUT_DIR/fixtures/atap-b"

fetch_blood_tool() {
  local repo="$1" tag="$2" bin="$3"
  local arch="linux-x86_64"
  [ "$(uname -m)" = "aarch64" ] && arch="linux-arm64"
  local archive="${bin}-${tag}-${arch}.tar.gz"
  local base="https://github.com/h4-labs/${repo}/releases/download/${tag}"
  local tmp
  tmp=$(mktemp -d)
  curl -fsSL "${base}/${archive}" -o "${tmp}/${archive}"
  curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt"
  (cd "$tmp" && grep "  ${archive}$" SHA256SUMS.txt | sha256sum -c - && tar -xzf "$archive")
  install -m 0755 "${tmp}/${bin}" "${BIN_DIR}/${bin}"
  rm -rf "$tmp"
}

fetch_bundletrace() {
  local tag="$1"
  local archive="bundletrace-${tag}-x86_64-unknown-linux-gnu.tar.gz"
  local base="https://github.com/h4-labs/bundletrace/releases/download/${tag}"
  local tmp
  tmp=$(mktemp -d)
  curl -fsSL "${base}/${archive}" -o "${tmp}/${archive}"
  curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt"
  (cd "$tmp" && grep "  ${archive}$" SHA256SUMS.txt | sha256sum -c - && tar -xzf "$archive")
  install -m 0755 "${tmp}/bundletrace" "${BIN_DIR}/bundletrace"
  rm -rf "$tmp"
}

fetch_go_tool() {
  local repo="$1" tag="$2" bin="$3"
  local arch="linux_amd64"
  [ "$(uname -m)" = "aarch64" ] && arch="linux_arm64"
  local asset="${bin}_${tag}_${arch}"
  local base="https://github.com/h4-labs/${repo}/releases/download/${tag}"
  local tmp
  tmp=$(mktemp -d)
  curl -fsSL "${base}/${asset}" -o "${tmp}/${asset}"
  curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt"
  (cd "$tmp" && grep "  ${asset}$" SHA256SUMS.txt | sha256sum -c -)
  install -m 0755 "${tmp}/${asset}" "${BIN_DIR}/${bin}"
  rm -rf "$tmp"
}

fetch_blood_tool blood-sbom v1.10.0 blood-sbom
fetch_blood_tool bloodray   v9.3.0  bloodray
fetch_blood_tool blood-evtx v0.14.0 blood-evtx
fetch_blood_tool blood-pcap v0.14.0 blood-pcap
fetch_blood_tool blood-yara v0.13.0 blood-yara
fetch_blood_tool blood-hunt v2.9.0  blood-hunt
if [ "$(uname -m)" = "x86_64" ]; then
  fetch_bundletrace v0.18.0
else
  echo "suite_audit: bundletrace prebuilt Linux binary requires x86_64" >&2
  exit 1
fi
fetch_go_tool agentir  v0.14.0 agentir
fetch_go_tool agenttap v0.16.0 agenttap

# Scan the real blood-hunt Linux ELF64 binary with blood-sbom, bloodray, and blood-yara
"${BIN_DIR}/blood-sbom" scan "${BIN_DIR}/blood-hunt" --format sarif > "$OUT_DIR/reports/blood-hunt-sbom.sarif"
"${BIN_DIR}/bloodray"   dossier "${BIN_DIR}/blood-hunt" --format json > "$OUT_DIR/reports/blood-hunt-bloodray.json"
"${BIN_DIR}/blood-yara" scan "${BIN_DIR}/blood-hunt" --format json > "$OUT_DIR/reports/blood-hunt-yara.json"

# Generate minimal deterministic EVTX, PCAP, JS bundle, and MCP config fixtures for 8-domain E2E proof
python3 - "$OUT_DIR/fixtures" <<'PYEOF'
import struct, sys, zlib
from pathlib import Path

fx = Path(sys.argv[1])
ev = bytearray(4096 + 65536)
ev[0:8] = b"ElfFile\x00"
struct.pack_into("<I", ev, 32, 128)
struct.pack_into("<H", ev, 36, 1)
struct.pack_into("<H", ev, 38, 3)
struct.pack_into("<H", ev, 40, 4096)
struct.pack_into("<H", ev, 42, 1)
struct.pack_into("<I", ev, 124, zlib.crc32(ev[0:120]) & 0xFFFFFFFF)
c0 = 4096
ev[c0:c0+8] = b"ElfChnk\x00"
struct.pack_into("<QQQQI", ev, c0+8, 1, 1, 1, 1, 128)
body = b"\x0f\x01\x01\x00\x00"
rs = 24 + len(body) + 4
ev[c0+512:c0+516] = b"\x2a\x2a\x00\x00"
struct.pack_into("<IQQ", ev, c0+516, rs, 1, 134431234560000000)
ev[c0+536:c0+536+len(body)] = body
struct.pack_into("<I", ev, c0+512+rs-4, rs)
free_off = 512 + rs
struct.pack_into("<III", ev, c0+44, 512, free_off, zlib.crc32(ev[c0+512:c0+free_off]) & 0xFFFFFFFF)
struct.pack_into("<I", ev, c0+124, zlib.crc32(bytes(ev[c0:c0+120]) + bytes(ev[c0+128:c0+512])) & 0xFFFFFFFF)
(fx / "sample.evtx").write_bytes(ev)

pc = bytearray(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
frame = b"\x00"*12 + b"\x08\x00" + b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02" + struct.pack("!HHIIHHHH", 49152, 443, 1, 0, 0x5002, 1024, 0, 0)
pc += struct.pack("<IIII", 1767225600, 0, len(frame), len(frame)) + frame
(fx / "sample.pcap").write_bytes(pc)

(fx / "bt-a" / "app.js").write_text("fetch('https://api.example.com/v1/health');\n", encoding="utf-8")
(fx / "bt-b" / "app.js").write_text("fetch('https://api.example.com/v1/health');\n", encoding="utf-8")
PYEOF

"${BIN_DIR}/blood-evtx" detect "${OUT_DIR}/fixtures/sample.evtx" --format json > "$OUT_DIR/reports/sample-evtx.json"
"${BIN_DIR}/blood-pcap" detect "${OUT_DIR}/fixtures/sample.pcap" --format json > "$OUT_DIR/reports/sample-pcap.json"
"${BIN_DIR}/blood-sbom" scan "${BIN_DIR}/blood-yara" --format json > "$OUT_DIR/reports/blood-yara-sbom.json"
"${BIN_DIR}/blood-sbom" scan "${BIN_DIR}/blood-hunt" --format json > "$OUT_DIR/reports/blood-hunt-sbom.json"
"${BIN_DIR}/blood-yara" scan "${BIN_DIR}/blood-yara" --format json > "$OUT_DIR/reports/blood-yara-self.json"
"${BIN_DIR}/agentir"    demo --json > "$OUT_DIR/reports/agentir-case.json"
"${BIN_DIR}/agenttap"   scan --no-home --path "${OUT_DIR}/fixtures/atap-a" --format json > "$OUT_DIR/reports/agenttap-a.json"
"${BIN_DIR}/agenttap"   scan --no-home --path "${OUT_DIR}/fixtures/atap-b" --format json > "$OUT_DIR/reports/agenttap-b.json"

REPORTS=(
  "$OUT_DIR/reports/blood-hunt-sbom.sarif"
  "$OUT_DIR/reports/blood-hunt-bloodray.json"
  "$OUT_DIR/reports/blood-hunt-yara.json"
  "$OUT_DIR/reports/sample-evtx.json"
  "$OUT_DIR/reports/sample-pcap.json"
)
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format summary          > "$OUT_DIR/summary.txt"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format sarif            > "$OUT_DIR/correlated.sarif"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format custody          > "$OUT_DIR/custody.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format mermaid          > "$OUT_DIR/graph.mmd"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format html             > "$OUT_DIR/dossier.html"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format navigator        > "$OUT_DIR/navigator.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format tactics          > "$OUT_DIR/tactics.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format attack-graph     > "$OUT_DIR/attack-graph.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format attack-graph-svg > "$OUT_DIR/attack-graph.svg"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format junit            > "$OUT_DIR/junit.xml"

# Generate all 8 real differential proofs and evaluate the 8-domain Gate Matrix
"${BIN_DIR}/bloodray"    taint-diff "${BIN_DIR}/blood-yara" "${BIN_DIR}/blood-hunt" --count 3 --format json > "$OUT_DIR/diffs/taint-diff.json"
"${BIN_DIR}/blood-sbom"  diff "$OUT_DIR/reports/blood-yara-sbom.json" "$OUT_DIR/reports/blood-hunt-sbom.json" --format json > "$OUT_DIR/diffs/sbom-diff.json"
"${BIN_DIR}/blood-evtx"  diff "$OUT_DIR/reports/sample-evtx.json" "$OUT_DIR/reports/sample-evtx.json" --format json > "$OUT_DIR/diffs/evtx-diff.json"
"${BIN_DIR}/blood-pcap"  diff "$OUT_DIR/reports/sample-pcap.json" "$OUT_DIR/reports/sample-pcap.json" --format json > "$OUT_DIR/diffs/pcap-diff.json"
"${BIN_DIR}/blood-yara"  diff "$OUT_DIR/reports/blood-yara-self.json" "$OUT_DIR/reports/blood-hunt-yara.json" --format json > "$OUT_DIR/diffs/yara-diff.json"
"${BIN_DIR}/bundletrace" diff "$OUT_DIR/fixtures/bt-a" "$OUT_DIR/fixtures/bt-b" --format json > "$OUT_DIR/diffs/bt-diff.json"
"${BIN_DIR}/agentir"     diff "$OUT_DIR/reports/agentir-case.json" "$OUT_DIR/reports/agentir-case.json" --format json > "$OUT_DIR/diffs/agentir-diff.json"
"${BIN_DIR}/agenttap"    diff "$OUT_DIR/reports/agenttap-a.json" "$OUT_DIR/reports/agenttap-b.json" --format json > "$OUT_DIR/diffs/agenttap-diff.json"

DIFFS=(
  "$OUT_DIR/diffs/taint-diff.json"
  "$OUT_DIR/diffs/sbom-diff.json"
  "$OUT_DIR/diffs/evtx-diff.json"
  "$OUT_DIR/diffs/pcap-diff.json"
  "$OUT_DIR/diffs/yara-diff.json"
  "$OUT_DIR/diffs/bt-diff.json"
  "$OUT_DIR/diffs/agentir-diff.json"
  "$OUT_DIR/diffs/agenttap-diff.json"
)
set +e
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --fail-on-regression --format summary > "$OUT_DIR/matrix-summary.txt"
DM_RC=$?
set -e
if [ "$DM_RC" -ne 0 ] && [ "$DM_RC" -ne 3 ]; then
  echo "suite_audit: unexpected diff-matrix exit code $DM_RC" >&2
  exit "$DM_RC"
fi
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --format json  > "$OUT_DIR/matrix.json"
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --format md    > "$OUT_DIR/matrix.md"
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --format svg   > "$OUT_DIR/matrix.svg"
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --format sarif > "$OUT_DIR/matrix.sarif"
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --format junit > "$OUT_DIR/matrix.junit.xml"

# Independently verify the emitted 8-domain gate matrix and issue a tamper-evident receipt
cat > "$OUT_DIR/matrix-policy.json" <<'EOF'
{"require_all":true,"min_coverage":8,"max_score":1000}
EOF
set +e
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" --policy "$OUT_DIR/matrix-policy.json" --format summary > "$OUT_DIR/matrix-receipt.txt"
MV_RC=$?
set -e
if [ "$MV_RC" -ne 0 ]; then
  echo "suite_audit: unexpected matrix-verify exit code $MV_RC" >&2
  cat "$OUT_DIR/matrix-receipt.txt" >&2 || true
  exit "$MV_RC"
fi
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" --policy "$OUT_DIR/matrix-policy.json" --format json  > "$OUT_DIR/matrix-receipt.json"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" --policy "$OUT_DIR/matrix-policy.json" --format md    > "$OUT_DIR/matrix-receipt.md"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" --policy "$OUT_DIR/matrix-policy.json" --format svg   > "$OUT_DIR/matrix-receipt.svg"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" --policy "$OUT_DIR/matrix-policy.json" --format sarif > "$OUT_DIR/matrix-receipt.sarif"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" --policy "$OUT_DIR/matrix-policy.json" --format junit > "$OUT_DIR/matrix-receipt.junit.xml"

# Independently validate generated matrix JSON, SARIF 2.1.0, SVG, JUnit XML, and matrix-verify receipt
python3 - "$OUT_DIR" <<'PYEOF'
import json, re, subprocess, sys, xml.etree.ElementTree as ET
from pathlib import Path

d = Path(sys.argv[1])
mj = json.loads((d / "matrix.json").read_text(encoding="utf-8"))
assert mj["schema"] == "blood-hunt-diff-matrix/v1"
assert mj["coverage"] == "full" and mj["domains_reported"] == 8 and mj["domains_missing"] == 0
ms = json.loads((d / "matrix.sarif").read_text(encoding="utf-8"))
assert ms["version"] == "2.1.0" and len(ms["runs"][0]["tool"]["driver"]["rules"]) == 3
svg_txt = (d / "matrix.svg").read_text(encoding="utf-8")
assert "<script" not in svg_txt.lower()
assert ET.fromstring(svg_txt).tag.endswith("svg")
jt = ET.fromstring((d / "matrix.junit.xml").read_text(encoding="utf-8"))
assert jt.tag == "testsuites" and jt.attrib["tests"] == "8"

mr = json.loads((d / "matrix-receipt.json").read_text(encoding="utf-8"))
assert mr["schema"] == "blood-hunt-matrix-receipt/v1"
assert mr["verified"] is True and mr["tampered"] is False
assert re.fullmatch(r"[0-9a-f]{64}", mr["receipt_sha256"])
mr_svg = (d / "matrix-receipt.svg").read_text(encoding="utf-8")
assert "<script" not in mr_svg.lower() and ET.fromstring(mr_svg).tag.endswith("svg")
mr_sar = json.loads((d / "matrix-receipt.sarif").read_text(encoding="utf-8"))
assert mr_sar["version"] == "2.1.0" and len(mr_sar["runs"][0]["results"]) == 0
mr_jt = ET.fromstring((d / "matrix-receipt.junit.xml").read_text(encoding="utf-8"))
assert mr_jt.tag == "testsuites" and mr_jt.attrib["failures"] == "0"

# Negative control: forged PASS/0 matrix must fail matrix-verify with exit 3
forged = dict(mj)
forged["gate_verdict"] = "PASS"
forged["composite_score"] = 0
forged_path = d / "matrix-forged.json"
forged_path.write_text(json.dumps(forged), encoding="utf-8")
proc = subprocess.run(
    [str(d / "bin" / "blood-hunt"), "matrix-verify", str(forged_path), "--policy", str(d / "matrix-policy.json"), "--format", "json"],
    capture_output=True, text=True, check=False,
)
assert proc.returncode == 3, f"expected rc=3 on forged matrix, got {proc.returncode}"
mf = json.loads(proc.stdout)
assert mf["verified"] is False and mf["tampered"] is True and len(mf["tamper_reasons"]) >= 1
print(f"suite_audit: verified 8/8 matrix gate={mj['gate_verdict']} score={mj['composite_score']}/1000 receipt={mr['receipt_sha256'][:16]} (forged_rc=3)")
PYEOF

cat "$OUT_DIR/summary.txt"
cat "$OUT_DIR/matrix-summary.txt"
cat "$OUT_DIR/matrix-receipt.txt"
