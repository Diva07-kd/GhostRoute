# GhostRoute — OSSEM Common Telemetry Pack Specification

This document provides the complete architectural summary, directory tree, field mapping guide, and developer integration details for the **OSSEM Common Telemetry Pack**.

---

## 1. Architectural Summary & Pipeline Flow

The **OSSEM Knowledge Pack** implements a vendor-neutral Common Data Model (CDM) and a configurable mapping engine to translate raw logs from diverse sources into a standard format.

```
[ Raw Ingested Log (e.g. Sysmon EventID 1) ]
                      │
                      ▼
            [ Provider Registry ]
 (Look up schema, field maps, & type conversions)
                      │
                      ▼
             [ Mapping Engine ]
  (Translates keys to dot-notation e.g. process.path)
                      │
                      ▼
         [ Canonical Event Builder ]
 (Groups fields & builds Pydantic Event entity schema)
                      │
                      ▼
   [ Mapped ATT&CK Data Component Metadata ]
  (e.g. Process Creation linked from ATT&CK Pack)
```

---

## 2. Directory Structure

```
knowledge_packs/ossem_pack/
├── pack.json                 # Package manifest descriptor
├── pack.py                   # OssemKnowledgePack main interface
├── models.py                 # Nested immutable Pydantic entities (Event, Process, etc.)
├── query.py                  # OssemQueryService (lookup, autocomplete, field searches)
├── statistics.py             # Compiles telemetry mapping rates & coverage percentages
├── parser/
│   ├── loader.py             # Custom provider JSON/YAML configs loader
│   ├── validator.py          # Validates field conflicts & mapping schemas
│   ├── canonical_builder.py  # Assembles flat keys to nested Pydantic Event objects
│   ├── mapping_engine.py     # Performs renames, type conversions, & default injections
│   ├── provider_registry.py  # Thread-safe ProviderRegistry
│   └── providers/
│       ├── __init__.py       # Built-in provider mappings registration index
│       ├── windows.py        # Windows Security Logs (EVTX) mappings
│       ├── sysmon.py         # Sysmon process, network, and registry mappings
│       ├── zeek.py           # Zeek network connection metadata mappings
│       ├── suricata.py       # Suricata eve.json alerts mappings
│       ├── syslog.py         # Linux Syslog process & shell mappings
│       ├── cef.py            # ArcSight Common Event Format mappings
│       └── cloudtrail.py     # AWS CloudTrail API auditable mappings
├── cache/                    # Fast indexing cache storage
├── docs/
│   └── OSSEM_SCHEMA_GUIDE.md # Technical specification & developer guide
└── tests/
    └── test_ossem_pack.py    # Unit tests covering CDM validation & normalization
```

---

## 3. Field Mapping Guide

Raw logs from Windows, Linux, and Cloud providers often use different names for the same parameter (e.g. `NewProcessName` vs `Image` vs `process.path`). OSSEM maps these into canonical dot-notation entities:

| Vendor Raw Field | Canonical OSSEM Field | Target Data Entity | Description |
| :--- | :--- | :--- | :--- |
| `EventID` / `eventTime` | `event_code` | Event Metadata | Unique vendor event identification code. |
| `Image` / `NewProcessName` | `process.path` | `Process` | The absolute path to the process executable. |
| `CommandLine` | `process.command_line` | `Process` | Command line arguments used for execution. |
| `TargetUserName` / `User` | `user.name` | `User` | Username or logon ID of target account. |
| `SourceIp` / `id.orig_h` | `network.source_ip` | `Network` | Originating source IPv4/IPv6 address. |
| `DestinationPort` | `network.dest_port` | `Network` | Target destination network port. |

---

## 4. Provider Mapping Guide (Example Config)

A new log provider is registered via code or by storing a YAML/JSON descriptor in the configuration directory:

```yaml
provider_name: "sysmon"
log_type: "sysmon"
schema_version: "1.0.0"

field_mappings:
  EventID: "event_code"
  UtcTime: "timestamp"
  Computer: "host.hostname"
  User: "user.name"
  Image: "process.path"
  CommandLine: "process.command_line"

type_conversions:
  event_code: "str"

default_values:
  host.os: "windows"

required_fields:
  - event_code
  - timestamp
  - host.hostname

attack_mappings:
  "1": ["Process", "Process Creation"]
  "3": ["Network Traffic", "Network Connection"]
```

---

## 5. Developer Guide — How to Register a Custom Provider

1. Call `pack.loader.load_provider_from_file(Path("path/to/provider.yaml"))`.
2. The custom provider is validated for mapping conflicts or illegal type conversions.
3. Once registered, raw logs matching the provider are instantly mapped to the OSSEM CDM by calling `pack.normalize_log(raw_log, "provider_name")`.
