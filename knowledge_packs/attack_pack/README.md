# MITRE ATT&CK STIX Knowledge Pack & Relationship Engine

This directory implements the authoritative **MITRE ATT&CK STIX 2.1 Knowledge Pack** for GhostRoute. It acts as a modular, queryable directed graph representation of the ATT&CK Enterprise Matrix framework.

---

## 1. Directory Structure

```
knowledge_packs/attack_pack/
├── pack.json                 # Knowledge Pack manifest descriptor
├── pack.py                   # AttackKnowledgePack (APIs, Graph, Traversals, Exporter)
├── models.py                 # Normalized immutable Pydantic schemas
├── parser.py                 # AttackStixParser (Ingestion & Advanced Validation)
├── data/
│   └── stix/
│       ├── .gitkeep          # Track folder
│       └── enterprise-attack.json # Ingested official MITRE STIX JSON bundle
├── cache/                    # Internal persistent lookup cache
└── tests/
    └── test_attack_parser.py # Comprehensive relationship & traversal tests
```

---

## 2. Ingestion & Advanced Validation Flow

```
[ Ingestion Trigger ] ──► Check local data/stix/enterprise-attack.json
                               │
            ┌──────────────────┴──────────────────┐
            ▼ (Exists)                            ▼ (Missing)
   [ STIX Parser Engine ]               [ Download from GitHub ]
            │                           (mitre-attack/attack-stix-data)
            ▼                                     │
   [ Spec Validation ] ◄──────────────────────────┘
   (spec_version == 2.1)
            │
            ▼
   [ Advanced Auditing Checks ]
   ├── Orphan Techniques (No tactic association)
   ├── Duplicate ID & Alias collision check
   └── Cycle Detection (DFS traversal on relationships)
            │
            ▼
   [ High-Performance Indexing & Graph Mapping ]
   (BFS/DFS Adjacency lists & optimized lookup tables)
```

---

## 3. Core Graph Traversal APIs (`pack.py`)

Adversary techniques and behaviors are represented as nodes, with relationships serving as directed edges. The pack supports fast, native graph traversals:

* **`find_children(node_id)` / `find_parent(node_id)`**: Resolves sub-technique hierarchical relations.
* **`find_related(node_id, relationship_type)`**: Traverses neighbor links (e.g. mapping group → tools, technique → mitigations).
* **`traverse_bfs(start_id)` / `traverse_dfs(start_id)`**: Full graph exploration paths returning list of traversed node UUIDs.
* **`find_shortest_path(start_id, end_id)`**: BFS pathfinding returning the shortest relationship sequence between two nodes.
* **`ancestor_lookup(node_id)` / `descendant_lookup(node_id)`**: Recursive hierarchical lookups.

---

## 4. Optimized Multi-Index Lookups

Allows lightning-fast mappings during live pipeline streaming:
* **`find_by_platform(platform)`**: Techniques targeting Windows, Linux, or Cloud.
* **`find_by_tactic(tactic_name)`**: Techniques mapped to a tactic.
* **`find_by_datasource(datasource_name)`**: Techniques needing specific log telemetry.
* **`find_by_alias(alias)`**: Group/Software resolution from common names (e.g. Cozy Bear → APT29).

---

## 5. Exporter & Autocomplete API

* **`autocomplete(prefix)`**: Pre-filters technique names and IDs for instant UI suggestion box popups.
* **`get_statistics()`**: Compiles counts of tactics, techniques, software, mitigations, and relationships, plus platform and tactic distributions.
* **`export_json(data_type)` / `export_csv(data_type)`**: Exports parsed datasets (`techniques`, `relationships`, `statistics`) in JSON and CSV formats.
