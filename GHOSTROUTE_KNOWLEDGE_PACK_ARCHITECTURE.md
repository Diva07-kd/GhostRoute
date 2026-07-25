# GhostRoute — Phase 10.5 Knowledge Pack Framework Architecture

This document presents the technical architecture, directory layout, API reference, developer integration guide, and Phase 11 roadmap for the **GhostRoute Knowledge Pack Framework**.

---

## 1. Architectural Overview & Summary

The **Knowledge Pack Framework** (`src/ghostroute/knowledge/`) is a modular, plugin-style infrastructure designed to isolate external cybersecurity knowledge sources (such as MITRE ATT&CK, SigmaHQ, Elastic, LOLBAS, OSSEM, MISP, and Threat Intelligence feeds) into self-contained units.

```
                         ┌────────────────────────────────────┐
                         │   KnowledgePackManager Controller  │
                         └─────────────────┬──────────────────┘
                                           │
          ┌────────────────────────────────┼────────────────────────────────┐
          ▼                                ▼                                ▼
┌──────────────────┐             ┌──────────────────┐             ┌──────────────────┐
│  Pack Loader     │             │  Thread-Safe     │             │  Pack Validator  │
│  (Manifest & Dir)│             │  Pack Registry   │             │  (Schema & Deps) │
└─────────┬────────┘             └─────────┬────────┘             └─────────┬────────┘
          │                                │                                │
          └────────────────────────────────┼────────────────────────────────┘
                                           ▼
                    ┌──────────────────────────────────────────────┐
                    │ BaseKnowledgePack (Abstract Base Interface) │
                    └──────────────────────┬───────────────────────┘
                                           │
         ┌──────────────────┬──────────────┴───────┬──────────────────┐
         ▼                  ▼                      ▼                  ▼
┌─────────────────┐ ┌───────────────┐   ┌─────────────────────┐ ┌──────────────┐
│  ATT&CK Pack    │ │  SigmaHQ Pack │   │     LOLBAS Pack     │ │  OSSEM Pack  │
│  (Phase 11.1)   │ │  (Phase 11.2) │   │     (Phase 11.3)    │ │  (Phase 11.4)│
└─────────────────┘ └───────────────┘   └─────────────────────┘ └──────────────┘
```

---

## 2. Directory Tree Structure

```
GhostRoute/
├── src/ghostroute/knowledge/
│   ├── __init__.py           # Core exports (Models, Registry, Base, Loader, Manager)
│   ├── base.py               # Abstract Base Class (BaseKnowledgePack)
│   ├── loader.py             # Manifest parser & filesystem auto-discovery
│   ├── manager.py            # Unified controller & diagnostic health auditor
│   ├── models.py             # Pydantic metadata, status, & semantic version models
│   ├── registry.py           # Thread-safe KnowledgePackRegistry
│   └── validator.py          # Validation engine for schema & dependency checks
├── knowledge_packs/          # Root directory for file-based Knowledge Packs
│   └── README.md             # Developer guidelines for pack creation
├── tests/
│   └── test_knowledge_packs.py # 100% passing unit test suite
```

---

## 3. Public API Overview

### `PackMetadata` Model (`models.py`)
- Represents provenance, license, supported platforms, log types, tactics, techniques, and data sources.

### `BaseKnowledgePack` Interface (`base.py`)
* `initialize() -> bool`: Initializes pack dependencies and prepares local assets.
* `load() -> bool`: Parses content into active memory.
* `unload() -> bool`: Frees held resources.
* `validate_contents() -> List[str]`: Performs deep content validation.
* `update() -> bool`: Refreshes rules (fails if read-only).
* `enable()` / `disable()`: Toggles pack active state.

### `KnowledgePackRegistry` (`registry.py`)
* `register(pack: BaseKnowledgePack, validate: bool = True) -> bool`
* `unregister(pack_name: str) -> bool`
* `enable(pack_name: str)` / `disable(pack_name: str)`
* `reload(pack_name: str)`
* `validate(pack_name: str) -> List[str]`
* `list() -> List[BaseKnowledgePack]`
* `lookup(pack_name: str) -> Optional[BaseKnowledgePack]`

### `KnowledgePackManager` (`manager.py`)
* `initialize_packs() -> List[BaseKnowledgePack]`
* `pin_version(pack_name: str, target_version: str)`
* `set_read_only(pack_name: str, read_only: bool)`
* `get_health_report() -> Dict[str, Any]`

---

## 4. Test Summary & Validation Report

### Automated Test Suite (`tests/test_knowledge_packs.py`)
* ✅ `test_semantic_version`: Major/Minor/Patch comparison and compatibility validation.
* ✅ `test_pack_registry_lifecycle`: Registration, activation, disabling, reloading, and unregistering.
* ✅ `test_registry_duplicate_error`: Ensures duplicate pack names raise `KeyError`.
* ✅ `test_validator_errors`: Catches invalid pack slugs, version formats, and missing files.
* ✅ `test_pack_loader_manifest_parsing`: Scans directories and parses `pack.json` / `pack.yaml`.
* ✅ `test_knowledge_pack_manager`: Pinning versions, enforcing read-only protections, and generating health reports.

**Result:** **100% Passing (6/6 Test Modules)**.

---

## 5. Developer Guide — How to Create a New Knowledge Pack

To create a new Knowledge Pack in Phase 11:

1. Create a subdirectory under `knowledge_packs/<pack_name>/`.
2. Add a `pack.json` or `pack.yaml` manifest:
```json
{
  "name": "attack_pack",
  "title": "MITRE ATT&CK Enterprise Matrix Pack",
  "description": "Provides ATT&CK STIX 2.1 taxonomy and data component mappings",
  "version": "1.0.0",
  "author": "GhostRoute Team",
  "license": "MIT",
  "supported_platforms": ["windows", "linux", "cloud"],
  "supported_log_types": ["evtx", "sysmon", "cloudtrail"],
  "supported_tactics": ["Initial Access", "Execution", "Credential Access", "Lateral Movement"],
  "supported_techniques": ["T1558", "T1003", "T1021", "T1059"],
  "priority": 10
}
```
3. GhostRoute will automatically discover, validate, and load your pack upon system startup!

---

## 6. Remaining Work for Phase 11 (Knowledge Integration)

Now that Phase 10.5 infrastructure is complete, Phase 11 can populate specific knowledge sources:

- **Phase 11.1 — ATT&CK Pack:** Populate `attack_pack` with ATT&CK v15.1 STIX 2.1 JSON definitions.
- **Phase 11.2 — SigmaHQ Pack:** Ingest official Windows & Sysmon rules into `sigma_pack`.
- **Phase 11.3 — LOLBAS Pack:** Ingest LOLBin YAML database into `lolbas_pack`.
- **Phase 11.4 — OSSEM Pack:** Ingest OSSEM Common Data Model into `ossem_pack`.
- **Phase 11.5 — Threat Intel Pack:** Connect MISP, OTX, and Abuse.ch live feeds.
