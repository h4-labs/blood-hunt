import assert from "node:assert/strict";
import fs from "node:fs";

const wasmPath = process.argv[2] || "web/blood-hunt.wasm";
const bytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(imports.length, 0, `expected 0 imports, got ${JSON.stringify(imports)}`);
console.log(`PASS [1/4]: 0 host imports (${bytes.length} bytes)`);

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
assert.equal(rules.rules.length, 8);
const tags = JSON.parse(await runCall(new Uint8Array(0), "tags"));
assert.ok(tags.tags.length >= 8);
console.log(`PASS [2/4]: rules JSON (8 HUNT-CORR rules, ${tags.tags.length} tags)`);

const bundle = [
  JSON.stringify({ schema: "blood-yara-report/v1", source: "drop.exe", matches: [{ rule_id: "BYARA-001", rule_name: "Inject", severity: "critical", tags: ["attack.t1055"] }] }),
  JSON.stringify({ schema: "blood-pcap-report/v1", source: "tap.pcap", alerts: [{ rule_id: "PCAP-SEC-004", severity: "medium", timestamp: "2026-12-30T01:00:00Z", message: "beacon" }] }),
].join("\x1e");
const rep = JSON.parse(await runCall(new TextEncoder().encode(bundle), "json"));
assert.equal(rep.schema, "blood-hunt-report/v1");
assert.ok(rep.correlations.some((c) => c.rule_id === "HUNT-CORR-001"));
console.log(`PASS [3/4]: cross-tool correlation inside 0-import wasm32 (score=${rep.risk_score}, grade=${rep.risk_grade}, corr=${rep.correlations.length})`);

const mmd = await runCall(new TextEncoder().encode(bundle), "mermaid");
assert.ok(mmd.startsWith("flowchart LR"));
console.log("PASS [4/4]: Mermaid kill-chain diagram emitted");
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
