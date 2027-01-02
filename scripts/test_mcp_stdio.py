#!/usr/bin/env python3
"""End-to-end streaming stdio MCP test for blood-hunt (13 tools + live streaming + attack graph + graph diff + 5-domain gate matrix + junit + error codes)."""
import json, subprocess, sys, tempfile, os
import xml.etree.ElementTree as ET

BIN = sys.argv[1]
PATHS = sys.argv[2:]
# Prove live streaming MCP behavior: receive initialize reply BEFORE closing stdin.
live = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    live.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}) + "\n")
    live.stdin.flush()
    first = json.loads(live.stdout.readline())
    assert first["id"] == 99 and first["result"]["serverInfo"]["version"] == "2.15.1", first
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
    {"jsonrpc": "2.0", "id": 19, "method": "tools/call", "params": {"name": "hunt_diff", "arguments": {"baseline_json": json.dumps({"nodes": [{"id": 0, "key": "tool:a", "label": "a", "kind": "tool", "tier": 0}, {"id": 1, "key": "entity:h", "label": "h", "kind": "entity", "tier": 1}, {"id": 2, "key": "rule:R1", "label": "R1", "kind": "rule", "tier": 2}, {"id": 3, "key": "stage:execution", "label": "Execution", "kind": "stage", "tier": 3, "stage_idx": 1}], "edges": [{"src": 0, "dst": 1, "kind": "observes"}, {"src": 1, "dst": 2, "kind": "triggers"}, {"src": 2, "dst": 3, "kind": "advances"}]}), "current_json": json.dumps({"nodes": [{"id": 0, "key": "tool:a", "label": "a", "kind": "tool", "tier": 0}, {"id": 1, "key": "entity:h", "label": "h", "kind": "entity", "tier": 1}], "edges": [{"src": 0, "dst": 1, "kind": "observes"}]}), "format": "json"}}},
    {"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "hunt_diff", "arguments": {"baseline_json": json.dumps({"nodes": [{"id": 0, "key": "tool:a", "label": "a", "kind": "tool", "tier": 0}], "edges": []}), "current_json": json.dumps({"nodes": [{"id": 0, "key": "tool:a", "label": "a", "kind": "tool", "tier": 0}, {"id": 1, "key": "entity:<script>", "label": "<script>", "kind": "entity", "tier": 1}], "edges": [{"src": 0, "dst": 1, "kind": "observes"}]}), "format": "svg"}}},
    {"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "hunt_diff", "arguments": {"baseline_json": json.dumps({"nodes": [{"id": 0, "key": "tool:a", "label": "a", "kind": "tool", "tier": 0}, {"id": 1, "key": "stage:execution", "label": "Execution", "kind": "stage", "tier": 3, "stage_idx": 1}], "edges": [{"src": 0, "dst": 1, "kind": "observes"}]}), "current_json": json.dumps({"nodes": [{"id": 0, "key": "tool:a", "label": "a", "kind": "tool", "tier": 0}, {"id": 1, "key": "stage:command-and-control", "label": "C2", "kind": "stage", "tier": 3, "stage_idx": 9}], "edges": [{"src": 0, "dst": 1, "kind": "observes"}]}), "format": "navigator"}}},
    {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "hunt_diff_matrix", "arguments": {"paths": [], "format": "json"}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "hunt_nope", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 11, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 12},
]
dm_tmp = []
try:
    fixtures = [
        ("taint.json", {"schema": "bloodray-taint-diff/v1", "path_a": "a.elf", "path_b": "b.elf", "verdict": "remediated", "regression_score": 0, "introduced_count": 0, "fixed_count": 1, "persisted_count": 0, "flows": [{"state": "fixed", "rule_id": "TAINT001", "sink": "system", "source": "param:rdi", "func_before": "f"}]}),
        ("evtx.json", {"schema": "blood-evtx-diff/v1", "base": "a.evtx", "head": "b.evtx", "verdict": "remediated", "regression_score": 0, "introduced_count": 1, "fixed_count": 0, "persisted_count": 0, "items": [{"state": "introduced", "category": "sigma", "rule_id": "S1", "severity": "critical", "label": "<script>xss</script>"}]}),
    ]
    for nm, obj in fixtures:
        tf = tempfile.NamedTemporaryFile("w", suffix="_" + nm, delete=False)
        json.dump(obj, tf); tf.close(); dm_tmp.append(tf.name)
    reqs.append({"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {"name": "hunt_diff_matrix", "arguments": {"paths": dm_tmp, "format": "json", "require_all": True}}})
    reqs.append({"jsonrpc": "2.0", "id": 24, "method": "tools/call", "params": {"name": "hunt_diff_matrix", "arguments": {"paths": dm_tmp, "format": "svg"}}})
    reqs.append({"jsonrpc": "2.0", "id": 25, "method": "tools/call", "params": {"name": "hunt_diff_matrix", "arguments": {"paths": dm_tmp, "format": "sarif", "require_all": True}}})
    reqs.append({"jsonrpc": "2.0", "id": 26, "method": "tools/call", "params": {"name": "hunt_diff_matrix", "arguments": {"paths": dm_tmp, "format": "junit", "require_all": True}}})
    base_mx = json.dumps({"schema": "blood-hunt-diff-matrix/v1", "version": "2.7.0", "gate_verdict": "PASS", "coverage": "partial", "require_all": False, "domains_reported": 1, "domains_missing": 7, "composite_score": 0, "domains": [{"domain": "agent-mcp", "label": "MCP Runtime", "tool": "agenttap", "present": True, "claimed_verdict": "clear", "verdict": "clear", "regression_score": 0, "introduced_count": 0, "fixed_count": 0, "persisted_count": 0, "sha256": "aa"}]})
    head_mx = json.dumps({"schema": "blood-hunt-diff-matrix/v1", "version": "2.8.0", "gate_verdict": "PASS", "coverage": "partial", "require_all": False, "domains_reported": 1, "domains_missing": 7, "composite_score": 0, "domains": [{"domain": "agent-mcp", "label": "MCP Runtime", "tool": "agenttap", "present": True, "claimed_verdict": "regressed", "verdict": "regressed", "regression_score": 100, "introduced_count": 1, "fixed_count": 0, "persisted_count": 0, "sha256": "bb"}]})
    reqs.append({"jsonrpc": "2.0", "id": 27, "method": "tools/call", "params": {"name": "hunt_matrix_diff", "arguments": {"baseline_json": base_mx, "current_json": head_mx, "format": "json"}}})
    reqs.append({"jsonrpc": "2.0", "id": 28, "method": "tools/call", "params": {"name": "hunt_matrix_diff", "arguments": {"baseline_json": base_mx, "current_json": head_mx, "format": "sarif"}}})
    reqs.append({"jsonrpc": "2.0", "id": 29, "method": "tools/call", "params": {"name": "hunt_matrix_verify", "arguments": {"matrix_json": base_mx, "policy_json": "{\"min_coverage\":1,\"expect_gate\":\"PASS\"}", "format": "json"}}})
    reqs.append({"jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": {"name": "hunt_matrix_verify", "arguments": {"matrix_json": head_mx, "policy_json": "{\"require_all\":true}", "format": "sarif"}}})
    reqs.append({"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {"name": "hunt_diff_matrix", "arguments": {"paths": dm_tmp, "format": "intoto", "require_all": True}}})
    reqs.append({"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {"name": "hunt_matrix_verify", "arguments": {"matrix_json": base_mx, "policy_json": "{\"min_coverage\":1,\"expect_gate\":\"PASS\"}", "format": "intoto"}}})
    payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
    proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
finally:
    for p in dm_tmp:
        if os.path.exists(p): os.unlink(p)
msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
by_id = {m.get("id"): m for m in msgs}
assert len(msgs) == 33, len(msgs)
assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-hunt"
assert by_id[1]["result"]["serverInfo"]["version"] == "2.15.1"
assert len(by_id[2]["result"]["tools"]) == 15
sarif = json.loads(by_id[3]["result"]["content"][0]["text"])
assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) >= 1
assert "Scope: entity" in by_id[4]["result"]["content"][0]["text"]
assert len(json.loads(by_id[5]["result"]["content"][0]["text"])["rules"]) == 40
assert len(json.loads(by_id[6]["result"]["content"][0]["text"])["tags"]) >= 9
assert "HUNT-CORR-009" in by_id[7]["result"]["content"][0]["text"]
vm = json.loads(by_id[8]["result"]["content"][0]["text"])
assert vm["ok"] is True and len(vm["models"]) == 16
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
dj = json.loads(by_id[19]["result"]["content"][0]["text"])
assert dj["schema"] == "blood-hunt-graph-diff/v1" and dj["verdict"] == "remediated" and dj["kill_chain"]["status"] == "severed" and dj["regression_score"] == 0
dsvg = by_id[20]["result"]["content"][0]["text"]
assert "<svg " in dsvg and "<script" not in dsvg.lower() and "&lt;script&gt;" in dsvg
dnav = json.loads(by_id[21]["result"]["content"][0]["text"])
assert dnav["versions"]["layer"] == "4.5" and any(t["techniqueID"] == "T1059" and t["color"] == "#3fb950" for t in dnav["techniques"]) and any(t["techniqueID"] == "T1071" and t["color"] == "#f85149" for t in dnav["techniques"])
assert by_id[22]["error"]["code"] == -32602
dmj = json.loads(by_id[23]["result"]["content"][0]["text"])
assert dmj["schema"] == "blood-hunt-diff-matrix/v1" and dmj["gate_verdict"] == "BLOCK" and dmj["domains_missing"] == 6 and dmj["domains_regressed"] == 1
dmsvg = by_id[24]["result"]["content"][0]["text"]
assert "<svg " in dmsvg and 'data-gate="BLOCK"' in dmsvg and "&lt;script&gt;xss&lt;/script&gt;" in dmsvg and "<script" not in dmsvg.lower()
dmsarif = json.loads(by_id[25]["result"]["content"][0]["text"])
assert dmsarif["version"] == "2.1.0"
dm_rids = {r["ruleId"] for r in dmsarif["runs"][0]["results"]}
assert {"DM-REGRESSED", "DM-VERDICT-TAMPERED", "DM-MISSING-REQUIRED"}.issubset(dm_rids), dm_rids
dmjunit = ET.fromstring(by_id[26]["result"]["content"][0]["text"])
assert dmjunit.tag == "testsuites" and dmjunit.attrib["tests"] == "8" and dmjunit.attrib["failures"] == "7" and dmjunit.attrib["skipped"] == "0"
mdj = json.loads(by_id[27]["result"]["content"][0]["text"])
assert mdj["schema"] == "blood-hunt-matrix-diff/v1" and mdj["trajectory_verdict"] == "BLOCK" and mdj["head_tampered"] is True and mdj["newly_regressed"] == 1
mdsarif = json.loads(by_id[28]["result"]["content"][0]["text"])
md_rids = {r["ruleId"] for r in mdsarif["runs"][0]["results"]}
assert {"MD-MATRIX-TAMPERED", "MD-NEW-REGRESSION"}.issubset(md_rids), md_rids
mv_ok = json.loads(by_id[29]["result"]["content"][0]["text"])
assert mv_ok["schema"] == "blood-hunt-matrix-receipt/v1" and mv_ok["verified"] is True and len(mv_ok["receipt_sha256"]) == 64
mv_bad = json.loads(by_id[30]["result"]["content"][0]["text"])
mv_rids = {r["ruleId"] for r in mv_bad["runs"][0]["results"]}
assert mv_bad["runs"][0]["properties"]["verified"] is False and {"MV-MATRIX-TAMPERED", "MV-POLICY-VIOLATION"}.issubset(mv_rids), mv_rids
dm_it = json.loads(by_id[31]["result"]["content"][0]["text"])
assert dm_it["_type"] == "https://in-toto.io/Statement/v1" and dm_it["predicateType"] == "https://h4-labs.github.io/blood-hunt/predicates/diff-matrix/v1" and dm_it["predicate"]["gateVerdict"] == "BLOCK" and len(dm_it["subject"]) == 3
mv_it = json.loads(by_id[32]["result"]["content"][0]["text"])
assert mv_it["_type"] == "https://in-toto.io/Statement/v1" and mv_it["predicateType"] == "https://h4-labs.github.io/blood-hunt/predicates/matrix-receipt/v1" and mv_it["predicate"]["verified"] is True and all(len(s["digest"]["sha256"]) == 64 for s in mv_it["subject"])
assert by_id[10]["error"]["code"] == -32602
assert by_id[11]["error"]["code"] == -32601
assert by_id[12]["error"]["code"] == -32600
assert sum(1 for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700) == 1
print("MCP STDIO SUITE PASSED: 34/34 checks (streaming stdio, 15 tools, 16 models, 40 rules, in-toto Statement v1, ...)")
