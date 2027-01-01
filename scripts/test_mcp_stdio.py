#!/usr/bin/env python3
"""End-to-end streaming stdio MCP test for blood-hunt (11 tools + live streaming + attack graph + junit + error codes)."""
import json, subprocess, sys
import xml.etree.ElementTree as ET

BIN = sys.argv[1]
PATHS = sys.argv[2:]
# Prove live streaming MCP behavior: receive initialize reply BEFORE closing stdin.
live = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    live.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}) + "\n")
    live.stdin.flush()
    first = json.loads(live.stdout.readline())
    assert first["id"] == 99 and first["result"]["serverInfo"]["version"] == "2.0.0", first
    live.stdin.close()
    assert live.wait(timeout=10) == 0
finally:
    if live.poll() is None:
        live.kill()

reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hunt_correlate", "arguments": {"paths": PATHS, "format": "sarif", "scope": "global"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "hunt_ingest_summary", "arguments": {"paths": PATHS, "scope": "entity"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "hunt_rules", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "hunt_tags", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "hunt_explain_rule", "arguments": {"rule_id": "HUNT-CORR-009"}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "hunt_verify_models", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "hunt_mermaid", "arguments": {"paths": PATHS}}},
    {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "hunt_custody", "arguments": {"paths": PATHS}}},
    {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "hunt_navigator", "arguments": {"paths": PATHS, "scope": "entity"}}},
    {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "hunt_tactics", "arguments": {"paths": PATHS, "scope": "entity"}}},
    {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "hunt_correlate", "arguments": {"paths": PATHS, "format": "junit", "scope": "global"}}},
    {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "hunt_attack_graph", "arguments": {"paths": PATHS, "scope": "entity", "format": "json"}}},
    {"jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": {"name": "hunt_attack_graph", "arguments": {"paths": PATHS, "scope": "entity", "format": "svg"}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "hunt_nope", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 11, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 12},
]
payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
by_id = {m.get("id"): m for m in msgs}
assert len(msgs) == 19
assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-hunt"
assert by_id[1]["result"]["serverInfo"]["version"] == "2.0.0"
assert len(by_id[2]["result"]["tools"]) == 11
sarif = json.loads(by_id[3]["result"]["content"][0]["text"])
assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) >= 1
assert "Scope: entity" in by_id[4]["result"]["content"][0]["text"]
assert len(json.loads(by_id[5]["result"]["content"][0]["text"])["rules"]) == 30
assert len(json.loads(by_id[6]["result"]["content"][0]["text"])["tags"]) >= 9
assert "HUNT-CORR-009" in by_id[7]["result"]["content"][0]["text"]
vm = json.loads(by_id[8]["result"]["content"][0]["text"])
assert vm["ok"] is True and len(vm["models"]) == 9
assert by_id[9]["result"]["content"][0]["text"].startswith("flowchart LR")
cust = json.loads(by_id[13]["result"]["content"][0]["text"])
assert cust["schema"] == "blood-hunt-custody/v1" and len(cust["bundle_sha256"]) == 64 and len(cust["artifacts"]) == len(PATHS)
nav = json.loads(by_id[14]["result"]["content"][0]["text"])
assert nav["versions"]["layer"] == "4.5" and nav["domain"] == "enterprise-attack" and isinstance(nav["techniques"], list)
tac = json.loads(by_id[15]["result"]["content"][0]["text"])
assert tac["schema"] == "blood-hunt-tactics/v1" and tac["total_stages"] == 12 and isinstance(tac["entity_risks"], list)
junit_xml = by_id[16]["result"]["content"][0]["text"]
root_el = ET.fromstring(junit_xml)
assert root_el.tag == "testsuites" and int(root_el.attrib["failures"]) >= 1
ag = json.loads(by_id[17]["result"]["content"][0]["text"])
assert ag["schema"] == "blood-hunt-attack-graph/v1" and ag["node_count"] >= 1 and isinstance(ag["choke_points"], list)
ag_svg = by_id[18]["result"]["content"][0]["text"]
assert "<svg " in ag_svg and "<script" not in ag_svg.lower() and "attack graph with shortest kill-chain path" in ag_svg
assert by_id[10]["error"]["code"] == -32602
assert by_id[11]["error"]["code"] == -32601
assert by_id[12]["error"]["code"] == -32600
assert sum(1 for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700) == 1
print("MCP STDIO SUITE PASSED: 20/20 checks (streaming stdio, 11 tools, 9 models, 30 rules, attack-graph json+svg, junit, custody, navigator v4.5, tactics, errors -32600/-32601/-32602/-32700)")
