"""
GhostRoute — Unit Tests for MITRE ATT&CK Knowledge Pack
=========================================================
Tests STIX bundle parsing, schema validation, relationship resolution,
lookup indexes, directed graph traversal (BFS/DFS/Shortest Path), advanced query APIs,
autocomplete, search, statistics, CSV/JSON export, and cycle detection.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.attack_pack.models import AttackPattern, Tactic, Relationship
from knowledge_packs.attack_pack.pack import AttackKnowledgePack
from knowledge_packs.attack_pack.parser import AttackStixParser


@pytest.fixture
def minimal_stix_bundle(tmp_path: Path) -> Path:
    """Generate a minimal valid STIX 2.1 bundle file."""
    bundle_data = {
      "type": "bundle",
      "id": "bundle--5f6e8d12-32a1-4328-98e3-99bd00c8b9fe",
      "spec_version": "2.1",
      "objects": [
        {
          "id": "x-mitre-tactic--d6b9d62d-944a-4d7a-b286-9bd6e60b1359",
          "type": "x-mitre-tactic",
          "name": "Credential Access",
          "description": "The adversary is trying to steal credentials.",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z",
          "x_mitre_shortname": "credential-access",
          "external_references": [
            {
              "source_name": "mitre-attack",
              "external_id": "TA0006",
              "url": "https://attack.mitre.org/tactics/TA0006"
            }
          ]
        },
        {
          "id": "attack-pattern--749a7a07-d8bf-c005-1be9-744f13bfc299",
          "type": "attack-pattern",
          "name": "Kerberoasting",
          "description": "Adversaries may request service tickets...",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z",
          "x_mitre_platforms": ["Windows"],
          "x_mitre_data_sources": ["Active Directory"],
          "kill_chain_phases": [
            {
              "kill_chain_name": "mitre-attack",
              "phase_name": "credential-access"
            }
          ],
          "external_references": [
            {
              "source_name": "mitre-attack",
              "external_id": "T1558.003",
              "url": "https://attack.mitre.org/techniques/T1558/003"
            }
          ]
        },
        {
          "id": "relationship--c6b9d62d-944a-4d7a-b286-9bd6e60b1359",
          "type": "relationship",
          "relationship_type": "subtechnique-of",
          "source_ref": "attack-pattern--749a7a07-d8bf-c005-1be9-744f13bfc299",
          "target_ref": "x-mitre-tactic--d6b9d62d-944a-4d7a-b286-9bd6e60b1359",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        },
        {
          "id": "intrusion-set--8868a0f1-87ab-462a-bf31-8e01b456cf78",
          "type": "intrusion-set",
          "name": "APT29",
          "description": "State-sponsored cyber espionage group.",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z",
          "x_mitre_aliases": ["APT29", "Cozy Bear"],
          "external_references": [
            {
              "source_name": "mitre-attack",
              "external_id": "G0016"
            }
          ]
        },
        {
          "id": "x-mitre-data-source--12345678-abcd-1234-abcd-123456789abc",
          "type": "x-mitre-data-source",
          "name": "Active Directory",
          "description": "Active Directory logs",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        },
        {
          "id": "unknown-stix-type--0000",
          "type": "unknown-stix-type",
          "name": "Preserved Unknown Object",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        }
      ]
    }
    stix_file = tmp_path / "enterprise-attack.json"
    stix_file.write_text(json.dumps(bundle_data), encoding="utf-8")
    return stix_file


def test_stix_parser_success(minimal_stix_bundle: Path):
    parser = AttackStixParser()
    assert parser.parse_bundle(minimal_stix_bundle)

    # Check parsed counts
    assert len(parser.tactics) == 1
    assert len(parser.techniques) == 1
    assert len(parser.relationships) == 1
    assert len(parser.groups) == 1
    assert len(parser.data_sources) == 1
    assert len(parser.preserved_objects) == 1

    # Verify normalization model properties
    tech = list(parser.techniques.values())[0]
    assert isinstance(tech, AttackPattern)
    assert tech.attack_id == "T1558.003"
    assert tech.is_subtechnique
    assert tech.parent_technique_id == "T1558"
    assert tech.url == "https://attack.mitre.org/techniques/T1558/003"

    tac = list(parser.tactics.values())[0]
    assert isinstance(tac, Tactic)
    assert tac.x_mitre_shortname == "credential-access"


def test_broken_references_validation(tmp_path: Path):
    # Rel with invalid target ref
    broken_bundle = {
      "type": "bundle",
      "id": "bundle--1234",
      "spec_version": "2.1",
      "objects": [
        {
          "id": "attack-pattern--749a7a07-d8bf-c005-1be9-744f13bfc299",
          "type": "attack-pattern",
          "name": "Kerberoasting",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        },
        {
          "id": "relationship--c6b9d62d-944a-4d7a-b286-9bd6e60b1359",
          "type": "relationship",
          "relationship_type": "subtechnique-of",
          "source_ref": "attack-pattern--749a7a07-d8bf-c005-1be9-744f13bfc299",
          "target_ref": "invalid-target-ref-id",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        }
      ]
    }
    stix_file = tmp_path / "broken-attack.json"
    stix_file.write_text(json.dumps(broken_bundle), encoding="utf-8")

    parser = AttackStixParser()
    parser.parse_bundle(stix_file)
    assert len(parser.broken_references) == 1
    assert parser.broken_references[0][1] == "target_ref"
    assert parser.broken_references[0][2] == "invalid-target-ref-id"


def test_attack_pack_query_apis(minimal_stix_bundle: Path):
    metadata = PackMetadata(
        name="attack_pack",
        title="MITRE ATT&CK STIX Knowledge Pack",
        description="Core ATT&CK taxonomy pack.",
        version="1.0.0",
    )
    
    # Instantiate pack pointing to minimal STIX file
    pack = AttackKnowledgePack(metadata=metadata, pack_dir=minimal_stix_bundle.parent)
    pack.stix_path = minimal_stix_bundle
    
    assert pack.load()
    assert pack.status == PackStatus.ACTIVE

    # Lookups
    tech = pack.get_technique("T1558.003")
    assert tech is not None
    assert tech.name == "Kerberoasting"

    tactic = pack.get_tactic("credential-access")
    assert tactic is not None
    assert tactic.name == "Credential Access"

    group = pack.get_group("G0016")
    assert group is not None
    assert group.name == "APT29"

    # Search query
    results = pack.search("roast")
    assert len(results) == 1
    assert results[0].attack_id == "T1558.003"
    
    # Listing functions
    assert len(pack.list_techniques()) == 1
    assert len(pack.list_tactics()) == 1

    # Cleanup
    assert pack.unload()
    assert len(pack.list_techniques()) == 0


def test_graph_traversals(minimal_stix_bundle: Path):
    metadata = PackMetadata(
        name="attack_pack",
        title="MITRE ATT&CK STIX Knowledge Pack",
        description="Core ATT&CK taxonomy pack.",
        version="1.0.0",
    )
    pack = AttackKnowledgePack(metadata=metadata, pack_dir=minimal_stix_bundle.parent)
    pack.stix_path = minimal_stix_bundle
    assert pack.load()

    # Traversal BFS/DFS
    bfs_nodes = pack.traverse_bfs("T1558.003")
    assert len(bfs_nodes) == 2  # technique -> tactic
    assert bfs_nodes[0] == "attack-pattern--749a7a07-d8bf-c005-1be9-744f13bfc299"

    dfs_nodes = pack.traverse_dfs("T1558.003")
    assert len(dfs_nodes) == 2

    # Shortest path
    path = pack.find_shortest_path("T1558.003", "credential-access")
    assert path is not None
    assert len(path) == 2
    assert path[0] == "attack-pattern--749a7a07-d8bf-c005-1be9-744f13bfc299"
    assert path[1] == "x-mitre-tactic--d6b9d62d-944a-4d7a-b286-9bd6e60b1359"


def test_advanced_indexing_and_search(minimal_stix_bundle: Path):
    metadata = PackMetadata(
        name="attack_pack",
        title="MITRE ATT&CK STIX Knowledge Pack",
        description="Core ATT&CK taxonomy pack.",
        version="1.0.0",
    )
    pack = AttackKnowledgePack(metadata=metadata, pack_dir=minimal_stix_bundle.parent)
    pack.stix_path = minimal_stix_bundle
    assert pack.load()

    # Find by platform
    win_techs = pack.find_by_platform("Windows")
    assert len(win_techs) == 1
    assert win_techs[0].attack_id == "T1558.003"

    # Find by datasource
    ds_techs = pack.find_by_datasource("Active Directory")
    assert len(ds_techs) == 1

    # Find by tactic
    tactic_techs = pack.find_by_tactic("credential-access")
    assert len(tactic_techs) == 1

    # Find by alias
    group_alias = pack.find_by_alias("Cozy Bear")
    assert len(group_alias) == 1
    assert group_alias[0].name == "APT29"

    # Autocomplete
    suggestions = pack.autocomplete("Kerb")
    assert len(suggestions) >= 1
    assert suggestions[0]["name"] == "Kerberoasting"


def test_statistics_and_export(minimal_stix_bundle: Path):
    metadata = PackMetadata(
        name="attack_pack",
        title="MITRE ATT&CK STIX Knowledge Pack",
        description="Core ATT&CK taxonomy pack.",
        version="1.0.0",
    )
    pack = AttackKnowledgePack(metadata=metadata, pack_dir=minimal_stix_bundle.parent)
    pack.stix_path = minimal_stix_bundle
    assert pack.load()

    # Stats
    stats = pack.get_statistics()
    assert stats["total_subtechniques"] == 1
    assert stats["total_tactics"] == 1
    assert stats["total_groups"] == 1

    # Export
    json_export = pack.export_json("statistics")
    assert "total_subtechniques" in json_export

    csv_export = pack.export_csv("techniques")
    assert "T1558.003" in csv_export


def test_cycle_detection(tmp_path: Path):
    # Rel source -> target -> source (Circular relationship cycle)
    cycle_bundle = {
      "type": "bundle",
      "id": "bundle--1234",
      "spec_version": "2.1",
      "objects": [
        {
          "id": "attack-pattern--1",
          "type": "attack-pattern",
          "name": "Node 1",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        },
        {
          "id": "attack-pattern--2",
          "type": "attack-pattern",
          "name": "Node 2",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        },
        {
          "id": "relationship--1",
          "type": "relationship",
          "relationship_type": "related-to",
          "source_ref": "attack-pattern--1",
          "target_ref": "attack-pattern--2",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        },
        {
          "id": "relationship--2",
          "type": "relationship",
          "relationship_type": "related-to",
          "source_ref": "attack-pattern--2",
          "target_ref": "attack-pattern--1",
          "created": "2020-01-01T00:00:00.000Z",
          "modified": "2020-01-01T00:00:00.000Z"
        }
      ]
    }
    stix_file = tmp_path / "cycle-attack.json"
    stix_file.write_text(json.dumps(cycle_bundle), encoding="utf-8")

    parser = AttackStixParser()
    parser.parse_bundle(stix_file)
    assert parser.has_cycles
    assert len(parser.cycle_paths) >= 1
