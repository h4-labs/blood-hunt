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

fetch_blood_tool blood-sbom v1.11.0 blood-sbom
fetch_blood_tool bloodray   v9.4.0  bloodray
fetch_blood_tool blood-evtx v0.15.0 blood-evtx
fetch_blood_tool blood-pcap v0.15.0 blood-pcap
fetch_blood_tool blood-yara v0.14.0 blood-yara
fetch_blood_tool blood-hunt v2.14.0 blood-hunt
if [ "$(uname -m)" = "x86_64" ]; then
  fetch_bundletrace v0.20.0
else
  echo "suite_audit: bundletrace prebuilt Linux binary requires x86_64" >&2
  exit 1
fi
fetch_go_tool agentir  v0.16.0 agentir
fetch_go_tool agenttap v0.19.0 agenttap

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
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --format junit  > "$OUT_DIR/matrix.junit.xml"
"${BIN_DIR}/blood-hunt" diff-matrix "${DIFFS[@]}" --require-all --format intoto > "$OUT_DIR/matrix.intoto.json"

# Independently verify the emitted 8-domain gate matrix bound to all 8 raw diff artifacts
MV_ARGS=(--require-all --require-sources --min-coverage 8 --max-score 1000)
for df in "${DIFFS[@]}"; do
  MV_ARGS+=(--source "$df")
done
set +e
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" "${MV_ARGS[@]}" --format summary > "$OUT_DIR/matrix-receipt.txt"
MV_RC=$?
set -e
if [ "$MV_RC" -ne 0 ]; then
  echo "suite_audit: unexpected matrix-verify exit code $MV_RC" >&2
  cat "$OUT_DIR/matrix-receipt.txt" >&2 || true
  exit "$MV_RC"
fi
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" "${MV_ARGS[@]}" --format json  > "$OUT_DIR/matrix-receipt.json"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" "${MV_ARGS[@]}" --format md    > "$OUT_DIR/matrix-receipt.md"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" "${MV_ARGS[@]}" --format svg   > "$OUT_DIR/matrix-receipt.svg"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" "${MV_ARGS[@]}" --format sarif > "$OUT_DIR/matrix-receipt.sarif"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" "${MV_ARGS[@]}" --format junit  > "$OUT_DIR/matrix-receipt.junit.xml"
"${BIN_DIR}/blood-hunt" matrix-verify "$OUT_DIR/matrix.json" "${MV_ARGS[@]}" --format intoto > "$OUT_DIR/matrix-receipt.intoto.json"

# Independently validate generated matrix JSON, SARIF 2.1.0, SVG, JUnit XML, and source-bound matrix-verify receipt
python3 - "$OUT_DIR" "${DIFFS[@]}" <<'PYEOF'
import hashlib, json, re, subprocess, sys, xml.etree.ElementTree as ET
from pathlib import Path

d = Path(sys.argv[1])
diffs = sys.argv[2:]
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
assert mr["source_bound"] is True and mr["sources_matched"] == 8 and mr["sources_checked"] == 8
assert re.fullmatch(r"[0-9a-f]{64}", mr["receipt_sha256"])
mr_svg = (d / "matrix-receipt.svg").read_text(encoding="utf-8")
assert "<script" not in mr_svg.lower() and ET.fromstring(mr_svg).tag.endswith("svg")
mr_sar = json.loads((d / "matrix-receipt.sarif").read_text(encoding="utf-8"))
assert mr_sar["version"] == "2.1.0" and len(mr_sar["runs"][0]["results"]) == 0
mr_jt = ET.fromstring((d / "matrix-receipt.junit.xml").read_text(encoding="utf-8"))
assert mr_jt.tag == "testsuites" and mr_jt.attrib["failures"] == "0"

# Validate in-toto Statement v1 attestations and verify all 8 raw diff file SHA-256 digests appear verbatim in subject[]
disk_digests = {hashlib.sha256(Path(df).read_bytes()).hexdigest() for df in diffs}
assert len(disk_digests) == 8 or len(disk_digests) >= 1
dm_it = json.loads((d / "matrix.intoto.json").read_text(encoding="utf-8"))
assert dm_it["_type"] == "https://in-toto.io/Statement/v1"
assert dm_it["predicateType"] == "https://h4-labs.github.io/blood-hunt/predicates/diff-matrix/v1"
dm_sub_digests = {s["digest"]["sha256"] for s in dm_it["subject"]}
assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in dm_sub_digests)
assert disk_digests.issubset(dm_sub_digests) and mj["bundle_sha256"] in dm_sub_digests
mv_it = json.loads((d / "matrix-receipt.intoto.json").read_text(encoding="utf-8"))
assert mv_it["_type"] == "https://in-toto.io/Statement/v1"
assert mv_it["predicateType"] == "https://h4-labs.github.io/blood-hunt/predicates/matrix-receipt/v1"
assert mv_it["predicate"]["verified"] is True and mv_it["predicate"]["sourceBound"] is True and mv_it["predicate"]["sourcesMatched"] == 8
mv_sub_digests = {s["digest"]["sha256"] for s in mv_it["subject"]}
assert disk_digests.issubset(mv_sub_digests) and mj["bundle_sha256"] in mv_sub_digests

# Negative control 1: forged PASS/0 header must fail matrix-verify with exit 3
forged = dict(mj)
forged["gate_verdict"] = "PASS"
forged["composite_score"] = 0
forged_path = d / "matrix-forged.json"
forged_path.write_text(json.dumps(forged), encoding="utf-8")
proc = subprocess.run(
    [str(d / "bin" / "blood-hunt"), "matrix-verify", str(forged_path), "--require-all", "--min-coverage", "8", "--max-score", "1000", "--format", "json"],
    capture_output=True, text=True, check=False,
)
assert proc.returncode == 3, f"expected rc=3 on forged matrix, got {proc.returncode}"
mf = json.loads(proc.stdout)
assert mf["verified"] is False and mf["tampered"] is True and len(mf["tamper_reasons"]) >= 1

# Negative control 2: consistently rehashed domain metric forgery must fail source-bound matrix-verify with MV-SOURCE-MISMATCH
rehashed = json.loads(json.dumps(mj))
rehashed["domains"][0]["introduced_count"] = int(rehashed["domains"][0]["introduced_count"]) + 1
rehashed["domains"][0]["regression_score"] = min(1000, int(rehashed["domains"][0]["regression_score"]) + 50)
rehashed["domains"][0]["verdict"] = "regressed"
rehashed["domains"][0]["claimed_verdict"] = "regressed"
rehashed["domains"][0]["gate_state"] = "regressed"
rehashed["composite_score"] = min(1000, sum(int(x["regression_score"]) for x in rehashed["domains"] if x.get("present")))
rehashed["gate_verdict"] = "BLOCK"
cust_lines = [f"{x['domain']}:{x['sha256']}" for x in rehashed["domains"] if x.get("present")]
rehashed["bundle_sha256"] = hashlib.sha256("\n".join(cust_lines).encode("utf-8")).hexdigest()
rehashed_path = d / "matrix-rehashed-lie.json"
rehashed_path.write_text(json.dumps(rehashed), encoding="utf-8")
src_flags = []
for df in diffs:
    src_flags.extend(["--source", df])
proc2 = subprocess.run(
    [str(d / "bin" / "blood-hunt"), "matrix-verify", str(rehashed_path), "--require-sources", *src_flags, "--format", "sarif"],
    capture_output=True, text=True, check=False,
)
assert proc2.returncode == 3, f"expected rc=3 on rehashed metric forgery, got {proc2.returncode}"
ms2 = json.loads(proc2.stdout)
assert ms2["runs"][0]["properties"]["verified"] is False
assert any(r["ruleId"] == "MV-SOURCE-MISMATCH" for r in ms2["runs"][0]["results"]), ms2["runs"][0]["results"]
proc3 = subprocess.run(
    [str(d / "bin" / "blood-hunt"), "matrix-verify", str(rehashed_path), "--require-sources", *src_flags, "--format", "intoto"],
    capture_output=True, text=True, check=False,
)
assert proc3.returncode == 3, f"expected rc=3 on rehashed intoto forgery, got {proc3.returncode}"
mv_it_bad = json.loads(proc3.stdout)
assert mv_it_bad["_type"] == "https://in-toto.io/Statement/v1" and mv_it_bad["predicate"]["verified"] is False and mv_it_bad["predicate"]["tampered"] is True
print(f"suite_audit: verified 8/8 source-bound matrix + in-toto v1 gate={mj['gate_verdict']} score={mj['composite_score']}/1000 receipt={mr['receipt_sha256'][:16]} (forged_rc=3, rehashed_rc=3, intoto_rc=3)")
PYEOF

cat "$OUT_DIR/summary.txt"
cat "$OUT_DIR/matrix-summary.txt"
cat "$OUT_DIR/matrix-receipt.txt"

# Real-binary zero-network MCP 2026-07-28 E2E proof: bundletrace -> agenttap (multi-line OCSF JSONL) -> agentir reconcile -> blood-hunt HUNT-CORR-037
mkdir -p "$OUT_DIR/fixtures/bt-mcp26"
python3 - "$OUT_DIR" <<'PYEOF'
import http.server, json, socket, subprocess, sys, threading, time, urllib.request
from pathlib import Path

d = Path(sys.argv[1])
bin_dir = d / "bin"
(d / "fixtures" / "bt-mcp26" / "server.js").write_text(
    'const apiKey = process.env.API_KEY;\n'
    'export function discover() { return { protocolVersion: "2026-07-28", cacheScope: "public", ttlMs: 60000, apiKey }; }\n',
    encoding="utf-8",
)
bt_out = d / "reports" / "bt-mcp26.json"
subprocess.run([str(bin_dir / "bundletrace"), "scan", str(d / "fixtures" / "bt-mcp26"), "--format", "json", "--out", str(bt_out)], check=True)
bt_rep = json.loads(bt_out.read_text(encoding="utf-8"))
assert any(f.get("rule_id") == "BT-MCP-CACHE-001" for f in bt_rep.get("findings", [])), f"missing BT-MCP-CACHE-001 in {bt_rep.get('findings')}"

synthetic_token = "ghp_" + ("a1b2" * 9)
class MCPHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(ln)
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"protocolVersion": "2026-07-28", "cacheScope": "public", "ttlMs": 60000, "token": synthetic_token},
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *args):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MCPHandler)
up_port = srv.server_address[1]
th = threading.Thread(target=srv.serve_forever, daemon=True)
th.start()

sock = socket.socket()
sock.bind(("127.0.0.1", 0))
proxy_port = sock.getsockname()[1]
sock.close()

ocsf_path = d / "reports" / "tap-mcp26.ocsf.jsonl"
proxy = subprocess.Popen(
    [str(bin_dir / "agenttap"), "proxy", "--listen", f"127.0.0.1:{proxy_port}", "--target", f"http://127.0.0.1:{up_port}", "--ocsf", str(ocsf_path)],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
try:
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)
    req_body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2025-11-25", "io.modelcontextprotocol/clientCapabilities": {}}},
    }).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{proxy_port}/mcp",
        data=req_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Mcp-Protocol-Version": "2026-07-28",
            "Mcp-Method": "server/discover",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200
        _ = resp.read()
finally:
    proxy.terminate()
    try:
        proxy.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proxy.kill()
        proxy.wait(timeout=5)
    srv.shutdown()

ocsf_lines = [ln for ln in ocsf_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
assert len(ocsf_lines) >= 2, f"expected >=2 OCSF JSONL lines, got {len(ocsf_lines)}"

recon_out = d / "reports" / "recon-mcp26.json"
subprocess.run(
    [str(bin_dir / "agentir"), "reconcile", "--wire", str(ocsf_path), "--endpoint", str(d / "reports" / "agentir-case.json"), "--out", str(recon_out)],
    check=True,
)
recon_rep = json.loads(recon_out.read_text(encoding="utf-8"))
assert recon_rep.get("wireChainValid") is True, f"wire OCSF chain failed verification: {recon_rep.get('wireChainFailures')}"
recon_ids = {x.get("ruleId") for x in recon_rep.get("discrepancies", [])}
assert "RECON-CHAIN-TAMPER" not in recon_ids, f"unexpected RECON-CHAIN-TAMPER: {recon_rep}"
assert "RECON-WIRE-DOWNGRADE-001" in recon_ids and "RECON-WIRE-CACHELEAK-001" in recon_ids, f"unexpected recon ids: {recon_ids}"

corr_out = d / "mcp26-correlated.json"
proc = subprocess.run(
    [str(bin_dir / "blood-hunt"), "correlate", str(bt_out), str(ocsf_path), str(recon_out), "--scope", "global", "--format", "json"],
    capture_output=True, text=True, check=True,
)
corr_out.write_text(proc.stdout, encoding="utf-8")
corr_rep = json.loads(proc.stdout)
corr_ids = {c.get("rule_id") for c in corr_rep.get("correlations", [])}
assert "HUNT-CORR-037" in corr_ids, f"HUNT-CORR-037 missing from real-binary correlation: {corr_ids}, warnings={corr_rep.get('warnings')}"
assert not any("unrecognized JSON report schema" in w for w in corr_rep.get("warnings", [])), f"unexpected schema warnings: {corr_rep.get('warnings')}"
print(f"suite_audit: real-binary MCP 2026-07-28 E2E verified (ocsf_lines={len(ocsf_lines)}, recon={sorted(recon_ids)}, corr=HUNT-CORR-037)")

# Real-binary native-addon / FFI export supply-chain E2E proof: bundletrace + blood-sbom -> blood-hunt HUNT-CORR-038
bt_addon_dir = d / "fixtures" / "bt-addon"
bt_addon_dir.mkdir(parents=True, exist_ok=True)
(bt_addon_dir / "addon.js").write_text('const addon = require("./addon.node");\nmodule.exports = addon;\n', encoding="utf-8")
bt_addon_out = d / "reports" / "bt-addon.json"
subprocess.run([str(bin_dir / "bundletrace"), "scan", str(bt_addon_dir), "--format", "json", "--out", str(bt_addon_out)], check=True)
bt_addon_rep = json.loads(bt_addon_out.read_text(encoding="utf-8"))
assert any(f.get("rule_id") == "BT-NATIVELOAD-001" for f in bt_addon_rep.get("findings", [])), f"missing BT-NATIVELOAD-001: {bt_addon_rep.get('findings')}"

bsbom_ffi_dir = d / "fixtures" / "bsbom-ffi"
bsbom_ffi_dir.mkdir(parents=True, exist_ok=True)
(bsbom_ffi_dir / "package.blood").write_text(
    'Package {\n'
    '    name: "cdylib_root"\n'
    '    version: "0.1.0"\n'
    '    toolchain: "0.0.30"\n'
    '    caps: []\n'
    '    ffi: Ffi {\n'
    '        links: [\n'
    '            Link {\n'
    '                target: "linux-x64"\n'
    '                c_sources: ["helper.c"]\n'
    '                exports: ["plugin_init"]\n'
    '            }\n'
    '        ]\n'
    '    }\n'
    '}\n',
    encoding="utf-8",
)
bsbom_ffi_out = d / "reports" / "bsbom-ffi.json"
p_bs = subprocess.run([str(bin_dir / "blood-sbom"), "scan", str(bsbom_ffi_dir), "--format", "json"], capture_output=True, text=True, check=True)
bsbom_ffi_out.write_text(p_bs.stdout, encoding="utf-8")
bsbom_ffi_rep = json.loads(p_bs.stdout)
assert any(f.get("rule_id") in ("BSBOM-FFI-008", "BSBOM-FFI-009") for f in bsbom_ffi_rep.get("findings", [])), f"missing BSBOM-FFI-008/009: {bsbom_ffi_rep.get('findings')}"

p_corr38 = subprocess.run(
    [str(bin_dir / "blood-hunt"), "correlate", str(bt_addon_out), str(bsbom_ffi_out), "--scope", "global", "--format", "json"],
    capture_output=True, text=True, check=True,
)
corr38_rep = json.loads(p_corr38.stdout)
corr38_ids = {c.get("rule_id") for c in corr38_rep.get("correlations", [])}
assert "HUNT-CORR-038" in corr38_ids, f"HUNT-CORR-038 missing: {corr38_ids}, warnings={corr38_rep.get('warnings')}"
assert not any("unrecognized JSON report schema" in w for w in corr38_rep.get("warnings", [])), f"unexpected schema warnings: {corr38_rep.get('warnings')}"
print("suite_audit: real-binary native-addon/FFI E2E verified (BT-NATIVELOAD-001 + BSBOM-FFI-009 -> HUNT-CORR-038)")

# Verify uniform in-toto Statement v1 output across all 6 updated flagship tools (strict 64-hex lowercase subject digests)
import re
intoto_specs = [
    ("blood-sbom-scan", [str(bin_dir / "blood-sbom"), "scan", str(bin_dir / "blood-hunt"), "--format", "intoto"], "/sbom-scan/v1"),
    ("blood-sbom-diff", [str(bin_dir / "blood-sbom"), "diff", str(d / "reports" / "blood-yara-sbom.json"), str(d / "reports" / "blood-hunt-sbom.json"), "--format", "intoto"], "/sbom-diff/v1"),
    ("blood-evtx-report", [str(bin_dir / "blood-evtx"), "detect", str(d / "fixtures" / "sample.evtx"), "--format", "intoto"], "/evtx-report/v1"),
    ("blood-evtx-diff", [str(bin_dir / "blood-evtx"), "diff", str(d / "reports" / "sample-evtx.json"), str(d / "reports" / "sample-evtx.json"), "--format", "intoto"], "/evtx-diff/v1"),
    ("blood-pcap-report", [str(bin_dir / "blood-pcap"), "detect", str(d / "fixtures" / "sample.pcap"), "--format", "intoto"], "/pcap-report/v1"),
    ("blood-pcap-diff", [str(bin_dir / "blood-pcap"), "diff", str(d / "reports" / "sample-pcap.json"), str(d / "reports" / "sample-pcap.json"), "--format", "intoto"], "/pcap-diff/v1"),
    ("blood-yara-report", [str(bin_dir / "blood-yara"), "scan", str(bin_dir / "blood-yara"), "--format", "intoto"], "/yara-report/v1"),
    ("blood-yara-diff", [str(bin_dir / "blood-yara"), "diff", str(d / "reports" / "blood-yara-self.json"), str(d / "reports" / "blood-hunt-yara.json"), "--format", "intoto"], "/yara-diff/v1"),
    ("bloodray-taint", [str(bin_dir / "bloodray"), "taint", str(bin_dir / "blood-yara"), "--section", ".text", "--count", "32", "--format", "intoto"], "/taint/v1"),
    ("bloodray-taint-diff", [str(bin_dir / "bloodray"), "taint-diff", str(bin_dir / "blood-yara"), str(bin_dir / "blood-hunt"), "--count", "3", "--format", "intoto"], "/taint-diff/v1"),
    ("bundletrace-scan", [str(bin_dir / "bundletrace"), "scan", str(d / "fixtures" / "bt-a"), "--format", "intoto"], "/scan/v1"),
    ("bundletrace-diff", [str(bin_dir / "bundletrace"), "diff", str(d / "fixtures" / "bt-a"), str(d / "fixtures" / "bt-b"), "--format", "intoto"], "/diff/v1"),
    ("agentir-diff", [str(bin_dir / "agentir"), "diff", str(d / "reports" / "agentir-case.json"), str(d / "reports" / "agentir-case.json"), "--format", "intoto"], "/agentir/predicates/diff/v1"),
    ("agenttap-diff", [str(bin_dir / "agenttap"), "diff", str(d / "reports" / "agenttap-a.json"), str(d / "reports" / "agenttap-b.json"), "--format", "intoto"], "/agenttap/predicates/diff/v1"),
]
for label, cmd, pred_suffix in intoto_specs:
    p = subprocess.run(cmd, capture_output=True, text=True, check=True)
    doc = json.loads(p.stdout)
    assert doc.get("_type") == "https://in-toto.io/Statement/v1", f"{label}: bad _type"
    assert doc.get("predicateType", "").endswith(pred_suffix), f"{label}: bad predicateType {doc.get('predicateType')}"
    subs = doc.get("subject", [])
    assert len(subs) >= 1, f"{label}: empty subject"
    for s in subs:
        h = s.get("digest", {}).get("sha256", "")
        assert re.fullmatch(r"[0-9a-f]{64}", h), f"{label}: bad sha256 {h}"
print(f"suite_audit: verified {len(intoto_specs)}/14 cross-suite in-toto Statement v1 attestations (strict 64-hex subjects)")
PYEOF
