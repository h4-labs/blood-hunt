import assert from "node:assert/strict";
import fs from "node:fs";

const wasmPath = process.argv[2] || "web/blood-hunt.wasm";
const bytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(imports.length, 0, `expected 0 imports, got ${JSON.stringify(imports)}`);
console.log(`PASS [1/5]: 0 host imports (${bytes.length} bytes)`);

async function runCall(inputBytes, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const fm = enc.encode(fmt);
  const inLen = Math.max(1, inputBytes.length), fmLen = Math.max(1, fm.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0, fmP = w.blood_alloc(fmLen, 16) >>> 0;
  let outCap = Math.max(131072, inputBytes.length * 4), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fmP, fm.length).set(fm);
    let n = w.bhunt_correlate(inP, inputBytes.length, fmP, fm.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = (-n) + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bhunt_correlate(inP, inputBytes.length, fmP, fm.length, outP, outCap);
    }
    assert.ok(n >= 0);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally { if (!trapped) { w.blood_free(inP, inLen); w.blood_free(fmP, fmLen); w.blood_free(outP, outCap); } }
}

const rules = JSON.parse(await runCall(new Uint8Array(0), "rules"));
assert.equal(rules.rules.length, 40);
const tags = JSON.parse(await runCall(new Uint8Array(0), "tags"));
assert.ok(tags.tags.length >= 9);
console.log(`PASS [2/6]: rules JSON (40 HUNT-CORR rules, ${tags.tags.length} tags)`);

const bundle = [
  JSON.stringify({ schema: "blood-yara-report/v1", source: "host-a.bin", matches: [{ rule_id: "BYARA-001", rule_name: "Inject", severity: "critical", tags: ["attack.t1055"] }] }),
  JSON.stringify({ schema: "blood-pcap-report/v1", source: "host-b.pcap", alerts: [{ rule_id: "PCAP-SEC-004", severity: "medium", timestamp: "2026-12-30T01:00:00Z", message: "beacon" }] }),
  JSON.stringify({ schema: "blood-evtx-report/v1", source: "host-a.evtx", sigma_matches: [{ rule_id: "SIG-001", level: "high", computer: "HOST-A", timestamp: "2026-12-30T00:59:00Z", title: "PS", tags: ["attack.t1059.001"] }] }),
].join("\x1e");
const repGlobal = JSON.parse(await runCall(new TextEncoder().encode(bundle), "json"));
assert.equal(repGlobal.schema, "blood-hunt-report/v1");
assert.equal(repGlobal.version, "2.15.1");
assert.equal(repGlobal.bundle_sha256.length, 64);
assert.equal(repGlobal.evidence_digests.length, 3);
assert.ok(repGlobal.correlations.some((c) => c.rule_id === "HUNT-CORR-001"));
assert.ok(repGlobal.correlations.some((c) => c.rule_id === "HUNT-CORR-009"));
assert.equal(repGlobal.timeline.length, 2);
assert.equal(repGlobal.timeline[0].timestamp, "2026-12-30T00:59:00Z");
console.log(`PASS [3/6]: global 3-tool triad correlation + timeline + custody SHA-256 (score=${repGlobal.risk_score}, grade=${repGlobal.risk_grade}, corr=${repGlobal.correlations.length})`);

const repEntity = JSON.parse(await runCall(new TextEncoder().encode(bundle), "json-entity"));
assert.equal(repEntity.scope, "entity");
assert.ok(!repEntity.correlations.some((c) => c.rule_id === "HUNT-CORR-001"), "disjoint hosts must not fire HUNT-CORR-001 under entity scope");
console.log("PASS [4/6]: entity-scoped isolation verified inside 0-import wasm32");

const mmd = await runCall(new TextEncoder().encode(bundle), "mermaid");
assert.ok(mmd.startsWith("flowchart LR"));
console.log("PASS [5/6]: Mermaid kill-chain diagram emitted");

const html = await runCall(new TextEncoder().encode(bundle), "html");
assert.ok(html.includes("<svg viewBox=") && !html.includes("<script>") && html.includes(repGlobal.bundle_sha256));
const custody = JSON.parse(await runCall(new TextEncoder().encode(bundle), "custody"));
assert.equal(custody.schema, "blood-hunt-custody/v1");
assert.equal(custody.bundle_sha256, repGlobal.bundle_sha256);
const nav = JSON.parse(await runCall(new TextEncoder().encode(bundle), "navigator"));
assert.equal(nav.versions.layer, "4.5");
assert.equal(nav.domain, "enterprise-attack");
assert.ok(nav.techniques.some((t) => t.techniqueID === "T1059.001"));
const tac = JSON.parse(await runCall(new TextEncoder().encode(bundle), "tactics"));
assert.equal(tac.schema, "blood-hunt-tactics/v1");
assert.equal(tac.total_stages, 12);
assert.ok(tac.tactic_span >= 3 && tac.entity_risks.length >= 1);
const junitXml = await runCall(new TextEncoder().encode(bundle), "junit");
assert.ok(junitXml.startsWith('<?xml version="1.0"') && junitXml.includes("<testsuites") && junitXml.includes("<failure "));
const ag = JSON.parse(await runCall(new TextEncoder().encode(bundle), "attack-graph"));
assert.equal(ag.schema, "blood-hunt-attack-graph/v1");
assert.ok(ag.node_count >= 4 && ag.edge_count >= 3 && ag.shortest_kill_chain.hops >= 2);
const agSvg = await runCall(new TextEncoder().encode(bundle), "attack-graph-svg");
assert.ok(agSvg.includes("<svg ") && agSvg.includes('data-edge="shortest_path"') && !agSvg.includes("<script"));
console.log(`PASS [6/7]: HTML SVG dossier + Attack Graph JSON/SVG (${ag.node_count} nodes, ${ag.choke_points.length} choke pts, ${ag.shortest_kill_chain.hops} hops) + JUnit XML + custody + Navigator v4.5 + tactics (${tac.tactic_span}/12 stages, depth=${tac.progression_depth}) verified`);

async function runDiff(baseStr, curStr, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const bU = enc.encode(baseStr), cU = enc.encode(curStr), fU = enc.encode(fmt);
  const bL = Math.max(1, bU.length), cL = Math.max(1, cU.length), fL = Math.max(1, fU.length);
  const bP = w.blood_alloc(bL, 16) >>> 0, cP = w.blood_alloc(cL, 16) >>> 0, fP = w.blood_alloc(fL, 16) >>> 0;
  let outCap = Math.max(131072, (bU.length + cU.length) * 4), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, bP, bU.length).set(bU);
    new Uint8Array(w.memory.buffer, cP, cU.length).set(cU);
    new Uint8Array(w.memory.buffer, fP, fU.length).set(fU);
    let n = w.bhunt_diff(bP, bU.length, cP, cU.length, fP, fU.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap); outCap = (-n) + 64; outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bhunt_diff(bP, bU.length, cP, cU.length, fP, fU.length, outP, outCap);
    }
    assert.ok(n >= 0);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally { if (!trapped) { w.blood_free(bP, bL); w.blood_free(cP, cL); w.blood_free(fP, fL); w.blood_free(outP, outCap); } }
}

const preG = JSON.stringify({
  schema: "blood-hunt-attack-graph/v1",
  nodes: [
    { id: 0, key: "tool:a", label: "a", kind: "tool", tier: 0 },
    { id: 1, key: "entity:dc<script>", label: "dc<script>", kind: "entity", tier: 1 },
    { id: 2, key: "rule:R1", label: "R1", kind: "rule", tier: 2 },
    { id: 3, key: "stage:execution", label: "Execution", kind: "stage", tier: 3, stage_idx: 1 }
  ],
  edges: [{ src: 0, dst: 1, kind: "observes" }, { src: 1, dst: 2, kind: "triggers" }, { src: 2, dst: 3, kind: "advances" }],
  choke_points: []
});
const postG = JSON.stringify({
  schema: "blood-hunt-attack-graph/v1",
  nodes: [{ id: 10, key: "tool:a", label: "a", kind: "tool", tier: 0 }, { id: 11, key: "entity:dc<script>", label: "dc<script>", kind: "entity", tier: 1 }],
  edges: [{ src: 10, dst: 11, kind: "observes" }]
});
const diffObj = JSON.parse(await runDiff(preG, postG, "json"));
assert.equal(diffObj.schema, "blood-hunt-graph-diff/v1");
assert.equal(diffObj.verdict, "remediated");
assert.equal(diffObj.kill_chain.status, "severed");
assert.equal(diffObj.regression_score, 0);
assert.equal(diffObj.choke_points.remediated.length, 2);
const diffSvg = await runDiff(preG, postG, "svg");
assert.ok(diffSvg.includes("<svg ") && diffSvg.includes("dc&lt;script&gt;") && !diffSvg.includes("<script"));
const diffMd = await runDiff(preG, postG, "md");
assert.ok(diffMd.includes("## Attack-Graph Diff"));
const diffErr = JSON.parse(await runDiff("{bad", postG, "json"));
assert.ok(typeof diffErr.error === "string" && diffErr.error.length > 0);
const diffNav = JSON.parse(await runDiff(preG, postG, "navigator"));
assert.equal(diffNav.versions.layer, "4.5");
assert.ok(diffNav.techniques.some((t) => t.techniqueID === "T1059" && t.color === "#3fb950"));
const crossDiffBundle = [
  JSON.stringify({ schema: "bloodray-taint-diff/v1", version: "9.2.1", path_a: "a.elf", path_b: "b.elf", flows: [{ state: "introduced", rule_id: "TAINT001", cwe: "CWE-78", severity: "critical", sink: "system", source: "param:rdi", func_after: "run_job" }] }),
  JSON.stringify({ base: "a", head: "b.elf", net_new_caps_count: 1, widened_caps: ["net: +[Process]"], new_ffi: ["ffi_mod"], new_unaudited: [], new_binary_imports: [], new_high_findings: [] }),
  JSON.stringify({ schema: "blood-evtx-report/v1", source: "b.evtx", sigma_hits: [{ rule_id: "S1", level: "high", computer: "b.elf", title: "cmd", tags: ["attack.t1059"] }] }),
].join("\x1e");
const crossRep = JSON.parse(await runCall(new TextEncoder().encode(crossDiffBundle), "json"));
assert.ok(crossRep.correlations.some((c) => c.rule_id === "HUNT-CORR-031"));
assert.ok(crossRep.correlations.some((c) => c.rule_id === "HUNT-CORR-032"));
console.log("PASS [7/8]: bhunt_diff remediation proof JSON/SVG/MD/Navigator + cross-domain taint-diff/sbom-diff correlations (031/032) verified in 0-import wasm32");

async function runMatrix(bundleStr, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const bU = enc.encode(bundleStr), fU = enc.encode(fmt);
  const bL = Math.max(1, bU.length), fL = Math.max(1, fU.length);
  const bP = w.blood_alloc(bL, 16) >>> 0, fP = w.blood_alloc(fL, 16) >>> 0;
  let outCap = Math.max(131072, bU.length * 4), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, bP, bU.length).set(bU);
    new Uint8Array(w.memory.buffer, fP, fU.length).set(fU);
    let n = w.bhunt_diff_matrix(bP, bU.length, fP, fU.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap); outCap = (-n) + 64; outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bhunt_diff_matrix(bP, bU.length, fP, fU.length, outP, outCap);
    }
    assert.ok(n >= 0);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally { if (!trapped) { w.blood_free(bP, bL); w.blood_free(fP, fL); w.blood_free(outP, outCap); } }
}

const dmBundle = [
  JSON.stringify({ schema: "bloodray-taint-diff/v1", path_a: "a.elf", path_b: "b.elf", verdict: "remediated", regression_score: 0, introduced_count: 0, fixed_count: 1, persisted_count: 0, flows: [{ state: "fixed", rule_id: "TAINT001", sink: "system", source: "param:rdi", func_before: "f" }] }),
  JSON.stringify({ base: "a", head: "b", net_new_caps_count: 1, widened_caps: ["net:+[Process]"], narrowed_caps: [], new_ffi: ["ffi_mod"], new_unaudited: [], new_binary_imports: [], new_high_findings: [], removed_deps: [] }),
  JSON.stringify({ schema: "blood-evtx-diff/v1", base: "a.evtx", head: "b.evtx", verdict: "remediated", regression_score: 0, introduced_count: 1, fixed_count: 0, persisted_count: 0, items: [{ state: "introduced", category: "sigma", rule_id: "S1", severity: "critical", label: "<script>dm</script>" }] }),
  JSON.stringify({ schema: "blood-pcap-diff/v1", base: "a.pcap", head: "b.pcap", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, new_ja4_count: 0, items: [] }),
  JSON.stringify({ schema: "blood-yara-diff/v1", base: "a.bin", head: "b.bin", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, rwx_delta: [0, 1], high_entropy_delta: [0, 0], items: [] }),
  JSON.stringify({ schema: "bundletrace-diff/v1", before_target: "app-v1.asar", after_target: "app-v2.asar", verdict: "regressed", regression_score: 200, introduced_count: 1, fixed_count: 0, auth_changes: [], ipc_regressions: [{ channel: "exec", reason: "unvalidated" }], webmcp_changed: [], crypto_regressions: [], permissions_added: [], findings_new: [], findings_resolved: [] }),
  JSON.stringify({ schema: "agentir-diff/v1", base: "a.json", head: "b.json", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, new_secrets_count: 0, carved_deleted_delta: [0, 0], sealed_delta: [0, 0], items: [] }),
  JSON.stringify({ schema: "agenttap-diff/v1", base: "s1.json", head: "s2.json", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, new_servers_count: 0, removed_servers_count: 0, items: [] }),
].join("\x1e");
const dmObj = JSON.parse(await runMatrix(dmBundle, "json"));
assert.equal(dmObj.schema, "blood-hunt-diff-matrix/v1");
assert.equal(dmObj.gate_verdict, "BLOCK");
assert.equal(dmObj.coverage, "full");
assert.equal(dmObj.domains_reported, 8);
assert.equal(dmObj.domains_regressed, 4);
const dmSvg = await runMatrix(dmBundle, "svg");
assert.ok(dmSvg.includes("<svg ") && dmSvg.includes('data-gate="BLOCK"') && dmSvg.includes('data-domain="bundle-asar"') && dmSvg.includes('data-domain="agent-dfir"') && dmSvg.includes('data-domain="agent-mcp"') && dmSvg.includes("&lt;script&gt;dm&lt;/script&gt;") && !dmSvg.includes("<script"));
const dmMd = await runMatrix(dmBundle, "md");
assert.ok(dmMd.includes("8-Domain Security Gate Matrix") && dmMd.includes("BLOCK"));
const dmStrict = JSON.parse(await runMatrix(JSON.stringify({ schema: "bloodray-taint-diff/v1", path_a: "a", path_b: "b", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, flows: [] }), "json-strict"));
assert.equal(dmStrict.gate_verdict, "BLOCK");
assert.equal(dmStrict.domains_missing, 7);
const dmBad = JSON.parse(await runMatrix("{bad", "json"));
assert.equal(dmBad.warnings.length, 1);
const dmSarif = JSON.parse(await runMatrix(dmBundle, "sarif"));
assert.equal(dmSarif.version, "2.1.0");
assert.ok(dmSarif.runs[0].results.some((r) => r.ruleId === "DM-REGRESSED"));
assert.ok(dmSarif.runs[0].results.some((r) => r.ruleId === "DM-VERDICT-TAMPERED"));
const dmJunit = await runMatrix(dmBundle, "junit");
assert.ok(dmJunit.startsWith('<?xml version="1.0"') && dmJunit.includes('tests="8" failures="4"') && dmJunit.includes("&lt;script&gt;dm&lt;/script&gt;") && !dmJunit.includes("<script>"));
const dmJunitStrict = await runMatrix(JSON.stringify({ schema: "bloodray-taint-diff/v1", path_a: "a", path_b: "b", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, flows: [] }), "junit-strict");
assert.ok(dmJunitStrict.includes('failures="7"') && dmJunitStrict.includes('type="missing_required"'));
console.log("PASS [8/8]: bhunt_diff_matrix 8-domain gate JSON/SVG/MD/SARIF/JUnit/strict/anti-forgery/malformed verified in 0-import wasm32");

async function runMatrixDiff(baseStr, headStr, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const bU = enc.encode(baseStr), hU = enc.encode(headStr), fU = enc.encode(fmt);
  const bL = Math.max(1, bU.length), hL = Math.max(1, hU.length), fL = Math.max(1, fU.length);
  const bP = w.blood_alloc(bL, 16) >>> 0, hP = w.blood_alloc(hL, 16) >>> 0, fP = w.blood_alloc(fL, 16) >>> 0;
  let outCap = Math.max(65536, (bU.length + hU.length) * 2), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, bP, bU.length).set(bU);
    new Uint8Array(w.memory.buffer, hP, hU.length).set(hU);
    new Uint8Array(w.memory.buffer, fP, fU.length).set(fU);
    let n = w.bhunt_matrix_diff(bP, bU.length, hP, hU.length, fP, fU.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap); outCap = (-n) + 64; outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bhunt_matrix_diff(bP, bU.length, hP, hU.length, fP, fU.length, outP, outCap);
    }
    assert.ok(n >= 0);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally { if (!trapped) { w.blood_free(bP, bL); w.blood_free(hP, hL); w.blood_free(fP, fL); w.blood_free(outP, outCap); } }
}

const cleanDm = await runMatrix(JSON.stringify({ schema: "agenttap-diff/v1", base: "s1", head: "s2", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, new_servers_count: 0, removed_servers_count: 0, items: [] }), "json");
const mdSelf = JSON.parse(await runMatrixDiff(cleanDm, cleanDm, "json"));
assert.equal(mdSelf.schema, "blood-hunt-matrix-diff/v1");
assert.equal(mdSelf.trajectory_verdict, "PASS");
assert.equal(mdSelf.base_tampered, false);
assert.equal(mdSelf.head_tampered, false);
assert.equal(mdSelf.net_score_delta, 0);
const mdTampered = JSON.parse(await runMatrixDiff(cleanDm, JSON.stringify({ ...JSON.parse(dmObj ? JSON.stringify(dmObj) : cleanDm), gate_verdict: "PASS" }), "json"));
assert.equal(mdTampered.head_tampered, true);
assert.equal(mdTampered.trajectory_verdict, "BLOCK");
const mdSvg = await runMatrixDiff(cleanDm, JSON.stringify(dmObj), "svg");
assert.ok(mdSvg.includes("<svg ") && mdSvg.includes('data-trajectory="BLOCK"') && !mdSvg.includes("<script"));
const mdSarif = JSON.parse(await runMatrixDiff(cleanDm, JSON.stringify(dmObj), "sarif"));
assert.equal(mdSarif.version, "2.1.0");
assert.ok(mdSarif.runs[0].results.some((r) => r.ruleId === "MD-NEW-REGRESSION"));
const mdJunit = await runMatrixDiff(cleanDm, JSON.stringify(dmObj), "junit");
assert.ok(mdJunit.startsWith('<?xml version="1.0"') && mdJunit.includes('type="newly_regressed"'));
console.log("PASS [9/10]: bhunt_matrix_diff release-over-release trajectory JSON/SVG/SARIF/JUnit/anti-forgery verified in 0-import wasm32");

async function runMatrixVerify(mxJson, polJson, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const mU = enc.encode(mxJson), pU = enc.encode(polJson), fU = enc.encode(fmt);
  const mL = Math.max(mU.length, 1), pL = Math.max(pU.length, 1), fL = Math.max(fU.length, 1);
  let outCap = 65536;
  let mP = w.blood_alloc(mL, 16) >>> 0, pP = w.blood_alloc(pL, 16) >>> 0, fP = w.blood_alloc(fL, 16) >>> 0, outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, mP, mU.length).set(mU);
    new Uint8Array(w.memory.buffer, pP, pU.length).set(pU);
    new Uint8Array(w.memory.buffer, fP, fU.length).set(fU);
    let n = w.bhunt_matrix_verify(mP, mU.length, pP, pU.length, fP, fU.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap); outCap = (-n) + 64; outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bhunt_matrix_verify(mP, mU.length, pP, pU.length, fP, fU.length, outP, outCap);
    }
    assert.ok(n >= 0);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally { if (!trapped) { w.blood_free(mP, mL); w.blood_free(pP, pL); w.blood_free(fP, fL); w.blood_free(outP, outCap); } }
}

const mvOk = JSON.parse(await runMatrixVerify(cleanDm, JSON.stringify({ min_coverage: 1, max_score: 0, expect_gate: "PASS" }), "json"));
assert.equal(mvOk.schema, "blood-hunt-matrix-receipt/v1");
assert.equal(mvOk.verified, true);
assert.equal(mvOk.tampered, false);
assert.match(mvOk.receipt_sha256, /^[0-9a-f]{64}$/);
const mvBad = JSON.parse(await runMatrixVerify(JSON.stringify({ ...JSON.parse(JSON.stringify(dmObj)), gate_verdict: "PASS" }), JSON.stringify({ expect_gate: "PASS", max_score: 0 }), "sarif"));
assert.equal(mvBad.version, "2.1.0");
assert.equal(mvBad.runs[0].properties.verified, false);
assert.ok(mvBad.runs[0].results.some((r) => r.ruleId === "MV-MATRIX-TAMPERED"));
assert.ok(mvBad.runs[0].results.some((r) => r.ruleId === "MV-POLICY-VIOLATION"));
const mvSvg = await runMatrixVerify(JSON.stringify({ ...JSON.parse(JSON.stringify(dmObj)), gate_verdict: "PASS" }), "{}", "svg");
assert.ok(mvSvg.includes('data-verified="false"') && mvSvg.includes('data-tampered="true"') && !mvSvg.includes("<script"));
console.log("PASS [10/11]: bhunt_matrix_verify integrity receipt JSON/SARIF/SVG/policy verified in 0-import wasm32");

async function runMatrixVerifySources(mxJson, srcBundle, polJson, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const mU = enc.encode(mxJson), sU = enc.encode(srcBundle), pU = enc.encode(polJson), fU = enc.encode(fmt);
  const mL = Math.max(mU.length, 1), sL = Math.max(sU.length, 1), pL = Math.max(pU.length, 1), fL = Math.max(fU.length, 1);
  let outCap = 65536;
  let mP = w.blood_alloc(mL, 16) >>> 0, sP = w.blood_alloc(sL, 16) >>> 0, pP = w.blood_alloc(pL, 16) >>> 0, fP = w.blood_alloc(fL, 16) >>> 0, outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, mP, mU.length).set(mU);
    new Uint8Array(w.memory.buffer, sP, sU.length).set(sU);
    new Uint8Array(w.memory.buffer, pP, pU.length).set(pU);
    new Uint8Array(w.memory.buffer, fP, fU.length).set(fU);
    let n = w.bhunt_matrix_verify_sources(mP, mU.length, sP, sU.length, pP, pU.length, fP, fU.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap); outCap = (-n) + 64; outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bhunt_matrix_verify_sources(mP, mU.length, sP, sU.length, pP, pU.length, fP, fU.length, outP, outCap);
    }
    assert.ok(n >= 0);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally { if (!trapped) { w.blood_free(mP, mL); w.blood_free(sP, sL); w.blood_free(pP, pL); w.blood_free(fP, fL); w.blood_free(outP, outCap); } }
}

const rawSrcAtap = JSON.stringify({ schema: "agenttap-diff/v1", base: "s1", head: "s2", verdict: "clear", regression_score: 0, introduced_count: 0, fixed_count: 0, persisted_count: 0, new_servers_count: 0, removed_servers_count: 0, items: [] });
const mvsOk = JSON.parse(await runMatrixVerifySources(cleanDm, rawSrcAtap, JSON.stringify({ require_sources: true }), "json"));
assert.equal(mvsOk.verified, true);
assert.equal(mvsOk.source_bound, true);
assert.equal(mvsOk.sources_matched, 1);
const rawSrcReg = JSON.stringify({ schema: "agenttap-diff/v1", base: "s1", head: "s2", verdict: "regressed", regression_score: 300, introduced_count: 1, fixed_count: 0, persisted_count: 0, new_servers_count: 1, removed_servers_count: 0, items: [] });
const mvsLie = JSON.parse(await runMatrixVerifySources(cleanDm, rawSrcReg, JSON.stringify({ require_sources: true }), "sarif"));
assert.equal(mvsLie.runs[0].properties.verified, false);
assert.ok(mvsLie.runs[0].results.some((r) => r.ruleId === "MV-SOURCE-MISMATCH"));
console.log("PASS [11/12]: bhunt_matrix_verify_sources source-bound attestation & rehash forgery detection verified in 0-import wasm32");
const dmIntoto = JSON.parse(await runMatrix(dmBundle, "intoto"));
assert.equal(dmIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(dmIntoto.predicateType, "https://h4-labs.github.io/blood-hunt/predicates/diff-matrix/v1");
assert.equal(dmIntoto.subject.length, 9);
assert.ok(dmIntoto.subject.every((s) => /^[0-9a-f]{64}$/.test(s.digest.sha256)));
const mvIntoto = JSON.parse(await runMatrixVerifySources(cleanDm, rawSrcAtap, JSON.stringify({ require_sources: true }), "intoto"));
assert.equal(mvIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(mvIntoto.predicateType, "https://h4-labs.github.io/blood-hunt/predicates/matrix-receipt/v1");
assert.equal(mvIntoto.predicate.verified, true);
assert.equal(mvIntoto.predicate.sourceBound, true);
assert.ok(mvIntoto.subject.length >= 2 && mvIntoto.subject.every((s) => /^[0-9a-f]{64}$/.test(s.digest.sha256)));
const mvIntotoLie = JSON.parse(await runMatrixVerifySources(cleanDm, rawSrcReg, JSON.stringify({ require_sources: true }), "intoto"));
assert.equal(mvIntotoLie.predicate.verified, false);
assert.equal(mvIntotoLie.predicate.tampered, true);
console.log("PASS [12/12]: in-toto Statement v1 attestations (diff-matrix + source-bound matrix-verify) verified in 0-import wasm32");
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
