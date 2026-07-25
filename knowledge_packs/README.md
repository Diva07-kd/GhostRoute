# GhostRoute Knowledge Packs Directory

This directory stores modular **Knowledge Packs** for external cybersecurity knowledge sources.

## 📦 Planned Future Knowledge Packs

- `attack_pack/` — MITRE ATT&CK Enterprise Matrix (STIX 2.1 taxonomy & data components)
- `sigma_pack/` — SigmaHQ Windows & Sysmon detection rule repository
- `elastic_pack/` — Elastic Security EQL detection rules
- `lolbas_pack/` — Living Off The Land Binaries, Scripts, and Libraries database
- `ossem_pack/` — OSSEM Common Data Model & event taxonomy dictionaries
- `threat_intel_pack/` — MISP, AlienVault OTX, Abuse.ch live threat intelligence feeds

## 🛠 Knowledge Pack Structure

Each Knowledge Pack subdirectory must contain a manifest (`pack.json` or `pack.yaml`):

```json
{
  "name": "sample_pack",
  "title": "Sample Knowledge Pack",
  "description": "Demonstration knowledge pack for GhostRoute",
  "version": "1.0.0",
  "author": "GhostRoute Team",
  "license": "MIT",
  "supported_platforms": ["windows"],
  "supported_log_types": ["evtx", "sysmon"],
  "supported_tactics": ["Credential Access", "Lateral Movement"],
  "supported_techniques": ["T1558.003", "T1021.002"],
  "priority": 100
}
```
