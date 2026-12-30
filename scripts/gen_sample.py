#!/usr/bin/env python3
"""Generate 4 synthetic sample reports (sbom, evtx, pcap, yara) for blood-hunt CI."""
import json, os, sys

out_dir = sys.argv[1] if len(sys.argv) > 1 else "/tmp/bhunt-samples"
os.makedirs(out_dir, exist_ok=True)
samples = {
    "sbom.json": {"schema": "blood-sbom-snapshot/v1", "root_name": "edge-svc", "findings": [
        {"rule_id": "BSBOM-TLS-001", "severity": "high", "message": "unaudited tls"},
        {"rule_id": "BSBOM-FFI-001", "severity": "high", "message": "native ffi"},
    ]},
    "evtx.json": {"schema": "blood-evtx-report/v1", "source": "dc01.evtx", "sigma_matches": [
        {"rule_id": "SIG-001", "level": "critical", "timestamp": "2026-12-30T01:00:00Z", "title": "PS cradle", "tags": ["attack.t1059.001", "attack.t1003.001", "attack.t1490"]},
    ], "tamper_alerts": [{"rule_id": "EVTX-TAMPER-001", "severity": "high", "message": "log cleared"}]},
    "pcap.json": {"schema": "blood-pcap-report/v1", "source": "tap0.pcap", "alerts": [
        {"rule_id": "PCAP-SEC-004", "severity": "medium", "timestamp": "2026-12-30T01:01:00Z", "message": "beacon"},
        {"rule_id": "PCAP-SEC-003", "severity": "critical", "timestamp": "2026-12-30T01:02:00Z", "message": "http auth"},
        {"rule_id": "PCAP-SEC-005", "severity": "medium", "timestamp": "2026-12-30T01:03:00Z", "message": "syn scan"},
        {"rule_id": "PCAP-SEC-011", "severity": "high", "timestamp": "2026-12-30T01:04:00Z", "message": "smbv1"},
    ]},
    "yara.json": {"schema": "blood-yara-report/v1", "source": "drop.exe", "matches": [
        {"rule_id": "BYARA-005", "rule_name": "LSASS", "severity": "critical", "tags": ["attack.t1003.001"]},
        {"rule_id": "BYARA-008", "rule_name": "PEM", "severity": "high", "tags": ["secret", "attack.t1552.004"]},
    ]},
}
for name, obj in samples.items():
    with open(os.path.join(out_dir, name), "w") as f:
        json.dump(obj, f)
print(f"Wrote {len(samples)} sample reports to {out_dir}")
