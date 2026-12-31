#!/usr/bin/env python3
"""End-to-end stdio MCP test for blood-hunt (7 tools + error codes)."""
import json, subprocess, sys

BIN = sys.argv[1]
PATHS = sys.argv[2:]
reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hunt_correlate", "arguments": {"paths": PATHS, "format": "sarif", "scope": "global"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "hunt_ingest_summary", "arguments": {"paths": PATHS, "scope": "entity"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "hunt_rules", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "hunt_tags", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "hunt_explain_rule", "arguments": {"rule_id": "HUNT-CORR-009"}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "hunt_verify_models", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "hunt_mermaid", "arguments": {"paths": PATHS}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "hunt_nope", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 11, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 12},
]
payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
by_id = {m.get("id"): m for m in msgs}
assert len(msgs) == 13
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-hunt"
assert by_id[1]["result"]["serverInfo"]["version"] == "0.7.0"
assert len(by_id[2]["result"]["tools"]) == 7
sarif = json.loads(by_id[3]["result"]["content"][0]["text"])
assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) >= 1
assert "Scope: entity" in by_id[4]["result"]["content"][0]["text"]
assert len(json.loads(by_id[5]["result"]["content"][0]["text"])["rules"]) == 22
assert len(json.loads(by_id[6]["result"]["content"][0]["text"])["tags"]) >= 9
assert "HUNT-CORR-009" in by_id[7]["result"]["content"][0]["text"]
vm = json.loads(by_id[8]["result"]["content"][0]["text"])
assert vm["ok"] is True and len(vm["models"]) == 4
assert by_id[9]["result"]["content"][0]["text"].startswith("flowchart LR")
assert by_id[10]["error"]["code"] == -32602
assert by_id[11]["error"]["code"] == -32601
assert by_id[12]["error"]["code"] == -32600
assert sum(1 for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700) == 1
print("MCP STDIO SUITE PASSED: 13/13 checks (7 tools, 4 models, errors -32600/-32601/-32602/-32700)")
