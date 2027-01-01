#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./suite-audit-out}"
BIN_DIR="${OUT_DIR}/bin"
mkdir -p "$BIN_DIR" "$OUT_DIR/reports" "$OUT_DIR/fixtures"

fetch_tool() {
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

fetch_tool blood-sbom v1.7.0 blood-sbom
fetch_tool bloodray   v9.0.0 bloodray
fetch_tool blood-evtx v0.11.0 blood-evtx
fetch_tool blood-pcap v0.11.0 blood-pcap
fetch_tool blood-yara v0.10.0 blood-yara
fetch_tool blood-hunt v2.0.0 blood-hunt

# Scan the real blood-hunt Linux ELF64 binary with blood-sbom, bloodray, and blood-yara
"${BIN_DIR}/blood-sbom" scan "${BIN_DIR}/blood-hunt" --format sarif > "$OUT_DIR/reports/blood-hunt-sbom.sarif"
"${BIN_DIR}/bloodray"   dossier "${BIN_DIR}/blood-hunt" --format json > "$OUT_DIR/reports/blood-hunt-bloodray.json"
"${BIN_DIR}/blood-yara" scan "${BIN_DIR}/blood-hunt" --format json > "$OUT_DIR/reports/blood-hunt-yara.json"

# Generate minimal deterministic EVTX + PCAP synthetic inputs for 6-tool end-to-end correlation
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
PYEOF

"${BIN_DIR}/blood-evtx" detect "${OUT_DIR}/fixtures/sample.evtx" --format json > "$OUT_DIR/reports/sample-evtx.json"
"${BIN_DIR}/blood-pcap" detect "${OUT_DIR}/fixtures/sample.pcap" --format json > "$OUT_DIR/reports/sample-pcap.json"

REPORTS=(
  "$OUT_DIR/reports/blood-hunt-sbom.sarif"
  "$OUT_DIR/reports/blood-hunt-bloodray.json"
  "$OUT_DIR/reports/blood-hunt-yara.json"
  "$OUT_DIR/reports/sample-evtx.json"
  "$OUT_DIR/reports/sample-pcap.json"
)
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format summary > "$OUT_DIR/summary.txt"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format sarif   > "$OUT_DIR/correlated.sarif"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format custody > "$OUT_DIR/custody.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format mermaid > "$OUT_DIR/graph.mmd"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format html      > "$OUT_DIR/dossier.html"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format navigator > "$OUT_DIR/navigator.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format tactics          > "$OUT_DIR/tactics.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format attack-graph     > "$OUT_DIR/attack-graph.json"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format attack-graph-svg > "$OUT_DIR/attack-graph.svg"
"${BIN_DIR}/blood-hunt" correlate "${REPORTS[@]}" --scope entity --format junit            > "$OUT_DIR/junit.xml"
cat "$OUT_DIR/summary.txt"
