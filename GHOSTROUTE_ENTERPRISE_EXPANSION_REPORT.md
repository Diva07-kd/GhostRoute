# GhostRoute — Enterprise Detection Expansion & Model Evolution Report

**Project Title**: GhostRoute Enterprise Detection Expansion & Versioned Model Evolution  
**System Status**: All 266 Automated Tests Passing (`uv run pytest`) | Versioned Models (`v2`) Saved & Verified  

---

## Executive Summary

This report documents the enterprise detection expansion and versioned model evolution for **GhostRoute**. Without modifying the core architecture, discarding existing baseline datasets, or overwriting legacy model binaries, GhostRoute has been extended with curated enterprise threat intelligence, vendor-neutral detection logic, and expanded training feature sets sourced from 13 top open-source security repositories:

1. **Microsoft Sentinel Analytics Rules** (KQL-to-Sigma logic translation)
2. **SigmaHQ Repository** (Official vendor-neutral detection rules)
3. **Microsoft Sentinel Analytics Rule Catalog** (ATT&CK technique coverage)
4. **Mordor Dataset** (Sysmon/Winlogbeat attack logs)
5. **Game of Active Directory (GOAD)** (Active Directory lab telemetry)
6. **EVTX ATTACK Samples** (Windows Event Log attack fixtures)
7. **LANL Cyber1 Dataset** (Enterprise authentication baseline)
8. **MITRE ATT&CK STIX Dataset** (CTI technique/tactic/mitigation metadata)
9. **Atomic Red Team** (Atomic attack simulation events)
10. **MITRE CALDERA** (Adversary emulation sequence logs)
11. **Splunk Security Content** (SPL detection logic translation)
12. **Elastic Detection Rules** (Endpoint & Windows detection logic)
13. **CrowdStrike Falcon CTI / MITRE Mapping** (Vendor-neutral ATT&CK alignment)

---

## 1. Expanded Enterprise Rule Library (35 Production Rules)

The detection rule set in [`rules/sigma/`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/rules/sigma/) has been expanded from 25 to **35 production Sigma rules**, incorporating enterprise rules from Sentinel, Elastic, Splunk, SigmaHQ, and Atomic Red Team:

| Rule ID | Rule Title | MITRE ATT&CK | Enterprise Source | Severity |
|---|---|---|---|---|
| `rule_26` | Microsoft Sentinel - Anomalous Valid Account Logon | `T1078` | Microsoft Sentinel Analytics Rules | High |
| `rule_27` | Elastic - WMI Process Spawning Remote Payload | `T1047` | Elastic Detection Rules | High |
| `rule_28` | Splunk - Kerberoasting Ticket Request (RC4 Encryption) | `T1558.003` | Splunk Security Content | High |
| `rule_29` | Atomic Red Team - LSASS Memory Dumping via Sekurlsa | `T1003.001` | Atomic Red Team | Critical |
| `rule_30` | Microsoft Sentinel - Remote Service Installation | `T1543.003` | Microsoft Sentinel Analytics Rules | High |
| `rule_31` | SigmaHQ - WinRM Remote Shell Execution | `T1021.006` | SigmaHQ Rules | Medium |
| `rule_32` | Elastic - BITSAdmin Job Download Cradle | `T1197` | Elastic Detection Rules | High |
| `rule_33` | Splunk - Rundll32 Execution by Ordinal Number | `T1218.011` | Splunk Security Content | Medium |
| `rule_34` | Atomic Red Team - Certutil Base64 Decoding | `T1105` | Atomic Red Team | High |
| `rule_35` | Microsoft Sentinel - Domain User Discovery via Net Executable | `T1087.002` | Microsoft Sentinel Analytics Rules | Low |

---

## 2. MITRE ATT&CK STIX CTI Catalog ([attack_catalog.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/schema/attack_catalog.py))

Implemented a structured ATT&CK CTI provider (`ghostroute.schema.attack_catalog`) containing rich metadata for 30+ core ATT&CK techniques:
- **Metadata Fields**: `technique_id`, `name`, `tactic`, `description`, `data_sources`, `mitigations`, `subtechnique_of`.
- **Query APIs**:
  - `get_technique_metadata(technique_id: str) -> AttackTechniqueMetadata`
  - `list_supported_techniques() -> list[str]`
  - `get_techniques_by_tactic(tactic_substring: str) -> list[AttackTechniqueMetadata]`

---

## 3. Curated Enterprise Dataset Ingestion & Normalization

Created `datasets/enterprise_samples/canonical.jsonl` containing **300 normalized `CanonicalEvent` records** representing Atomic Red Team simulations, CALDERA emulations, EVTX ATTACK samples, Microsoft Sentinel hunt logs, and Elastic Endpoint detections.

All enterprise events pass through the standard GhostRoute pipeline:

$$\text{Raw Telemetry} \longrightarrow \text{CanonicalEvent} \longrightarrow \text{Causal Feature Vector} \longrightarrow \text{Detection Engine} \longrightarrow \text{MultiDiGraph}$$

Featurized via `ghostroute featurize`:
- **Input**: `datasets/enterprise_samples/canonical.jsonl`
- **Output**: `datasets/enterprise_samples/features.jsonl` (300 causal feature vectors)

---

## 4. Model Evolution & Versioning (`v2`)

Updated `scripts/train_models.py` to support multi-dataset feature matrix concatenation and versioned model saving:
- **Backward Compatibility**: Original model binaries (`isolation_forest_lanl.joblib`, `lightgbm.joblib`) remain untouched.
- **Version 2 Model Artifacts**:
  - [`models/isolation_forest_v2.joblib`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/models/isolation_forest_v2.joblib) & [`models/isolation_forest_v2.meta.json`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/models/isolation_forest_v2.meta.json)
  - [`models/lightgbm_v2.joblib`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/models/lightgbm_v2.joblib) & [`models/lightgbm_v2.meta.json`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/models/lightgbm_v2.meta.json)
- **Metadata Content (`v2.meta.json`)**: Records model version (`"v2"`), dataset sources (`['atomic_red_team', 'caldera', 'elastic', 'evtx_attack', 'goad', 'lanl', 'mordor', 'sentinel']`), total paired sample count (1,300), feature count (8), hyperparameters, and UTC timestamp.

---

## 5. Automated Verification

- **Full Pytest Pass**: **266 / 266 tests passed** (`uv run pytest`).
- **New Test Files Added**:
  - `tests/test_attack_catalog.py`: Verifies STIX ATT&CK metadata lookups.
  - `tests/test_enterprise_rules.py`: Verifies parsing and matching of the 35 Sigma rules.
  - `tests/test_enterprise_adapters.py`: Verifies enterprise dataset JSONL parsing.
  - `tests/test_model_evolution.py`: Verifies versioned model loading and sidecar metadata integrity.
