"""
GhostRoute — MITRE ATT&CK STIX 2.1 Parser & Validator
======================================================
Ingests, validates, parses, and normalizes a STIX 2.1 Enterprise ATT&CK bundle
into strongly-typed Pydantic schemas. Includes relationship and cycle checks.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import structlog

from knowledge_packs.attack_pack.models import (
    AttackPattern,
    Campaign,
    DataComponent,
    DataSource,
    Group,
    Identity,
    MarkingDefinition,
    Mitigation,
    Relationship,
    Software,
    Tactic,
)

log = structlog.get_logger(__name__)

ATTACK_ID_PATTERN = re.compile(r"^(T|TA|G|S|C|M)\d{4}(\.\d{3})?$")


class AttackStixParser:
    """
    Parser for official MITRE ATT&CK STIX 2.1 JSON bundles.
    """

    def __init__(self) -> None:
        self.tactics: Dict[str, Tactic] = {}
        self.techniques: Dict[str, AttackPattern] = {}
        self.software: Dict[str, Software] = {}
        self.groups: Dict[str, Group] = {}
        self.campaigns: Dict[str, Campaign] = {}
        self.mitigations: Dict[str, Mitigation] = {}
        self.data_sources: Dict[str, DataSource] = {}
        self.data_components: Dict[str, DataComponent] = {}
        self.relationships: Dict[str, Relationship] = {}
        self.identities: Dict[str, Identity] = {}
        self.markings: Dict[str, MarkingDefinition] = {}

        # Preserved raw objects for unknown types
        self.preserved_objects: Dict[str, Dict[str, Any]] = {}

        # Audit validation statistics
        self.duplicate_ids: Set[str] = set()
        self.broken_references: List[Tuple[str, str, str]] = []  # (rel_id, ref_type, missing_id)
        self.invalid_ids: List[Tuple[str, str]] = []  # (obj_id, invalid_attack_id)
        self.duplicate_aliases: Dict[str, List[str]] = {}  # obj_id -> list of duplicates
        self.orphan_techniques: List[str] = []  # List of technique IDs
        self.has_cycles: bool = False
        self.cycle_paths: List[List[str]] = []

    def parse_bundle(self, bundle_path: Path) -> bool:
        """
        Parse and validate a STIX 2.1 JSON bundle from file.
        Returns True if parsed successfully.
        """
        if not bundle_path.exists():
            raise FileNotFoundError(f"STIX bundle file not found: {bundle_path}")

        try:
            with open(bundle_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as exc:
            raise ValueError(f"Failed to decode STIX JSON: {exc}")

        if not isinstance(data, dict) or data.get("type") != "bundle":
            raise ValueError("Invalid STIX bundle: Top-level object must have type 'bundle'.")

        stix_objects = data.get("objects", [])
        log.info("parsing_stix_bundle", path=str(bundle_path), object_count=len(stix_objects))

        # Reset states
        self.duplicate_ids.clear()
        self.broken_references.clear()
        self.invalid_ids.clear()
        self.duplicate_aliases.clear()
        self.orphan_techniques.clear()
        self.cycle_paths.clear()
        self.has_cycles = False

        # First pass: parse nodes (tactics, techniques, software, etc.)
        for obj in stix_objects:
            self._parse_single_object(obj)

        # Second pass: validate relationships, cycles, aliases, and orphans
        self._validate_relationships()
        self._validate_ids_and_aliases()
        self._detect_cycles()
        self._detect_orphans()

        log.info(
            "parsing_completed",
            tactics=len(self.tactics),
            techniques=len(self.techniques),
            software=len(self.software),
            groups=len(self.groups),
            relationships=len(self.relationships),
            preserved=len(self.preserved_objects),
            duplicates=len(self.duplicate_ids),
            broken_refs=len(self.broken_references),
            invalid_ids=len(self.invalid_ids),
            cycles=len(self.cycle_paths),
            orphans=len(self.orphan_techniques),
        )
        return True

    def _parse_single_object(self, obj: Dict[str, Any]) -> None:
        obj_id = obj.get("id")
        obj_type = obj.get("type")

        if not obj_id or not obj_type:
            log.warning("malformed_stix_object_missing_id_or_type", obj=obj)
            return

        # Check for duplicates
        if self._is_duplicate(obj_id, obj_type):
            self.duplicate_ids.add(obj_id)
            log.debug("duplicate_stix_id_found", obj_id=obj_id, obj_type=obj_type)
            return

        try:
            if obj_type == "x-mitre-tactic":
                self.tactics[obj_id] = Tactic(**obj)
            elif obj_type == "attack-pattern":
                self.techniques[obj_id] = AttackPattern(**obj)
            elif obj_type in ("malware", "tool"):
                self.software[obj_id] = Software(**obj)
            elif obj_type == "intrusion-set":
                self.groups[obj_id] = Group(**obj)
            elif obj_type == "campaign":
                self.campaigns[obj_id] = Campaign(**obj)
            elif obj_type == "course-of-action":
                self.mitigations[obj_id] = Mitigation(**obj)
            elif obj_type == "x-mitre-data-source":
                self.data_sources[obj_id] = DataSource(**obj)
            elif obj_type == "x-mitre-data-component":
                self.data_components[obj_id] = DataComponent(**obj)
            elif obj_type == "relationship":
                self.relationships[obj_id] = Relationship(**obj)
            elif obj_type == "identity":
                self.identities[obj_id] = Identity(**obj)
            elif obj_type == "marking-definition":
                self.markings[obj_id] = MarkingDefinition(**obj)
            else:
                self.preserved_objects[obj_id] = obj
        except Exception as exc:
            log.error("stix_object_parse_error", obj_id=obj_id, obj_type=obj_type, error=str(exc))
            self.preserved_objects[obj_id] = obj

    def _is_duplicate(self, obj_id: str, obj_type: str) -> bool:
        if obj_type == "x-mitre-tactic":
            return obj_id in self.tactics
        if obj_type == "attack-pattern":
            return obj_id in self.techniques
        if obj_type in ("malware", "tool"):
            return obj_id in self.software
        if obj_type == "intrusion-set":
            return obj_id in self.groups
        if obj_type == "campaign":
            return obj_id in self.campaigns
        if obj_type == "course-of-action":
            return obj_id in self.mitigations
        if obj_type == "x-mitre-data-source":
            return obj_id in self.data_sources
        if obj_type == "x-mitre-data-component":
            return obj_id in self.data_components
        if obj_type == "relationship":
            return obj_id in self.relationships
        if obj_type == "identity":
            return obj_id in self.identities
        if obj_type == "marking-definition":
            return obj_id in self.markings
        return obj_id in self.preserved_objects

    def _validate_relationships(self) -> None:
        """Verify that relationship source_refs and target_refs exist in the parsed objects."""
        all_node_ids = (
            set(self.tactics.keys())
            | set(self.techniques.keys())
            | set(self.software.keys())
            | set(self.groups.keys())
            | set(self.campaigns.keys())
            | set(self.mitigations.keys())
            | set(self.data_sources.keys())
            | set(self.data_components.keys())
            | set(self.identities.keys())
            | set(self.preserved_objects.keys())
        )

        for rel_id, rel in list(self.relationships.items()):
            if rel.x_mitre_deprecated:
                continue

            if rel.source_ref not in all_node_ids:
                self.broken_references.append((rel_id, "source_ref", rel.source_ref))

            if rel.target_ref not in all_node_ids:
                self.broken_references.append((rel_id, "target_ref", rel.target_ref))

    def _validate_ids_and_aliases(self) -> None:
        """Validate ATT&CK ID format patterns and find duplicate alias entries."""
        # Validate IDs
        all_objects = (
            list(self.techniques.values())
            + list(self.tactics.values())
            + list(self.groups.values())
            + list(self.software.values())
            + list(self.campaigns.values())
        )
        for obj in all_objects:
            aid = obj.attack_id
            if aid and not ATTACK_ID_PATTERN.match(aid):
                self.invalid_ids.append((obj.id, aid))

        # Check duplicate aliases in groups and software
        for obj_id, group in self.groups.items():
            aliases = group.x_mitre_aliases
            if aliases:
                dupes = {a for a in aliases if aliases.count(a) > 1}
                if dupes:
                    self.duplicate_aliases[obj_id] = list(dupes)

        for obj_id, sw in self.software.items():
            aliases = sw.x_mitre_aliases
            if aliases:
                dupes = {a for a in aliases if aliases.count(a) > 1}
                if dupes:
                    self.duplicate_aliases[obj_id] = list(dupes)

    def _detect_cycles(self) -> None:
        """DFS cycle detection for active relationship mappings."""
        adj: Dict[str, Set[str]] = {}
        for rel in self.relationships.values():
            if rel.x_mitre_deprecated:
                continue
            adj.setdefault(rel.source_ref, set()).add(rel.target_ref)

        visited: Dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited

        def dfs(node: str, path: List[str]) -> bool:
            visited[node] = 1
            path.append(node)
            for neighbor in adj.get(node, set()):
                state = visited.get(neighbor, 0)
                if state == 1:
                    # Found a cycle!
                    cycle_idx = path.index(neighbor)
                    self.cycle_paths.append(path[cycle_idx:] + [neighbor])
                    self.has_cycles = True
                elif state == 0:
                    dfs(neighbor, path)
            visited[node] = 2
            path.pop()
            return self.has_cycles

        for start_node in adj:
            if visited.get(start_node, 0) == 0:
                dfs(start_node, [])

    def _detect_orphans(self) -> None:
        """Detect techniques that have no relationship paths mapped to any tactic."""
        # Collect techniques that are active
        active_techs = {t_id for t_id, t in self.techniques.items() if not t.x_mitre_deprecated}

        # Build set of techniques mapped to tactics (directly or via parent subtechnique relationships)
        linked_techniques: Set[str] = set()

        for rel in self.relationships.values():
            if rel.x_mitre_deprecated:
                continue
            # If relationship maps a technique to a tactic
            if rel.relationship_type == "subtechnique-of":
                # Child is subtechnique of target parent
                linked_techniques.add(rel.source_ref)
                linked_techniques.add(rel.target_ref)
            elif rel.relationship_type == "mitigates":
                linked_techniques.add(rel.target_ref)
            elif rel.relationship_type == "uses":
                linked_techniques.add(rel.target_ref)

        # Check if technique has kill chain phases defined directly
        for t_id, tech in self.techniques.items():
            if tech.kill_chain_phases:
                linked_techniques.add(t_id)

        orphans = active_techs - linked_techniques
        self.orphan_techniques = sorted(list(orphans))
