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
assert.equal(rules.rules.length, 10);
const tags = JSON.parse(await runCall(new Uint8Array(0), "tags"));
assert.ok(tags.tags.length >= 9);
console.log(`PASS [2/5]: rules JSON (10 HUNT-CORR rules, ${tags.tags.length} tags)`);

const bundle = [
  JSON.stringify({ schema: "blood-yara-report/v1", source: "host-a.bin", matches: [{ rule_id: "BYARA-001", rule_name: "Inject", severity: "critical", tags: ["attack.t1055"] }] }),
  JSON.stringify({ schema: "blood-pcap-report/v1", source: "host-b.pcap", alerts: [{ rule_id: "PCAP-SEC-004", severity: "medium", timestamp: "2026-12-30T01:00:00Z", message: "beacon" }] }),
  JSON.stringify({ schema: "blood-evtx-report/v1", source: "host-a.evtx", sigma_matches: [{ rule_id: "SIG-001", level: "high", computer: "HOST-A", timestamp: "2026-12-30T00:59:00Z", title: "PS", tags: ["attack.t1059.001"] }] }),
].join("\x1e");
const repGlobal = JSON.parse(await runCall(new TextEncoder().encode(bundle), "json"));
assert.equal(repGlobal.schema, "blood-hunt-report/v1");
assert.equal(repGlobal.version, "0.2.4");
assert.ok(repGlobal.correlations.some((c) => c.rule_id === "HUNT-CORR-001"));
assert.ok(repGlobal.correlations.some((c) => c.rule_id === "HUNT-CORR-009"));
assert.equal(repGlobal.timeline.length, 2);
assert.equal(repGlobal.timeline[0].timestamp, "2026-12-30T00:59:00Z");
console.log(`PASS [3/5]: global 3-tool triad correlation + timeline (score=${repGlobal.risk_score}, grade=${repGlobal.risk_grade}, corr=${repGlobal.correlations.length})`);

const repEntity = JSON.parse(await runCall(new TextEncoder().encode(bundle), "json-entity"));
assert.equal(repEntity.scope, "entity");
assert.ok(!repEntity.correlations.some((c) => c.rule_id === "HUNT-CORR-001"), "disjoint hosts must not fire HUNT-CORR-001 under entity scope");
console.log("PASS [4/5]: entity-scoped isolation verified inside 0-import wasm32");

const mmd = await runCall(new TextEncoder().encode(bundle), "mermaid");
assert.ok(mmd.startsWith("flowchart LR"));
console.log("PASS [5/5]: Mermaid kill-chain diagram emitted");
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
