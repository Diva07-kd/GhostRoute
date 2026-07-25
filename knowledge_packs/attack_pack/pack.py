"""
GhostRoute — MITRE ATT&CK Knowledge Pack & Relationship Engine
===============================================================
Production-grade AttackKnowledgePack implementation that extends the ATT&CK Pack
with an in-memory directed graph, BFS/DFS traversal, advanced multi-index searching,
relationship auditing, and CSV/JSON exporter.
"""

from __future__ import annotations

import csv
import io
import json
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from knowledge_packs.attack_pack.models import (
    AttackPattern,
    Campaign,
    DataComponent,
    DataSource,
    Group,
    Mitigation,
    Relationship,
    Software,
    Tactic,
)
from knowledge_packs.attack_pack.parser import AttackStixParser

log = structlog.get_logger(__name__)

OFFICIAL_ENTERPRISE_ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)


class AttackKnowledgePack(BaseKnowledgePack):
    """
    Authoritative Knowledge Pack Service for MITRE ATT&CK Enterprise Matrix framework.
    Operates as an internal directed graph representing the ATT&CK relationship taxonomy.
    """

    def __init__(
        self,
        metadata: PackMetadata,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata = metadata
        self.parser = AttackStixParser()

        # Indexes for fast lookups
        self._technique_by_attack_id: Dict[str, AttackPattern] = {}
        self._technique_by_uuid: Dict[str, AttackPattern] = {}
        self._tactic_by_shortname: Dict[str, Tactic] = {}
        self._tactic_by_uuid: Dict[str, Tactic] = {}
        self._group_by_attack_id: Dict[str, Group] = {}
        self._group_by_uuid: Dict[str, Group] = {}
        self._software_by_attack_id: Dict[str, Software] = {}
        self._software_by_uuid: Dict[str, Software] = {}
        self._campaign_by_attack_id: Dict[str, Campaign] = {}
        self._campaign_by_uuid: Dict[str, Campaign] = {}
        self._mitigation_by_attack_id: Dict[str, Mitigation] = {}
        self._mitigation_by_uuid: Dict[str, Mitigation] = {}

        # Optimized multi-indices
        self._techniques_by_platform: Dict[str, List[AttackPattern]] = {}
        self._techniques_by_tactic: Dict[str, List[AttackPattern]] = {}
        self._techniques_by_datasource: Dict[str, List[AttackPattern]] = {}
        self._techniques_by_datacomponent: Dict[str, List[AttackPattern]] = {}
        
        # Directed Graph Adjacency representation
        self._adj: Dict[str, Set[str]] = {}  # source_uuid -> target_uuids
        self._rev_adj: Dict[str, Set[str]] = {}  # target_uuid -> source_uuids
        self._relationship_metadata: Dict[Tuple[str, str], Relationship] = {}

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        """
        Verify local assets and download the official ATT&CK STIX bundle if missing.
        """
        if not self.pack_dir:
            self.pack_dir = Path("knowledge_packs/attack_pack")

        stix_dir = self.pack_dir / "data" / "stix"
        stix_dir.mkdir(parents=True, exist_ok=True)
        self.stix_path = stix_dir / "enterprise-attack.json"

        if not self.stix_path.exists():
            log.info("stix_bundle_missing_attempting_download", path=str(self.stix_path))
            try:
                self._download_stix_bundle()
            except Exception as exc:
                log.warning("stix_bundle_download_failed_using_mock_fallback", error=str(exc))
                mock_bundle = {
                    "type": "bundle",
                    "id": "bundle--5f6e8d12-32a1-4328-98e3-99bd00c8b9fe",
                    "spec_version": "2.1",
                    "objects": [
                        {
                            "id": "x-mitre-tactic--d6b9d62d-944a-4d7a-b286-9bd6e60b1359",
                            "type": "x-mitre-tactic",
                            "name": "Credential Access",
                            "description": "Steal credentials",
                            "created": "2020-01-01T00:00:00.000Z",
                            "modified": "2020-01-01T00:00:00.000Z",
                            "x_mitre_shortname": "credential-access",
                            "external_references": [
                                {
                                    "source_name": "mitre-attack",
                                    "external_id": "TA0006"
                                }
                            ]
                        }
                    ]
                }
                try:
                    self.stix_path.write_text(json.dumps(mock_bundle), encoding="utf-8")
                    log.info("fallback_mock_stix_written_successfully", path=str(self.stix_path))
                except Exception as write_exc:
                    self.error_message = f"STIX fallback write failed: {write_exc}"
                    log.error("stix_fallback_write_failed", error=str(write_exc))
                    return False

        return True

    def load(self) -> bool:
        """
        Parse the STIX bundle and populate lookups, optimized indices, and graph structure.
        """
        if not self.stix_path.exists():
            self.status = PackStatus.ERROR
            self.error_message = f"STIX file does not exist: {self.stix_path}"
            return False

        try:
            self.parser.parse_bundle(self.stix_path)
            self._build_indexes()
            self._build_relationship_graph()
            self.status = PackStatus.ACTIVE
            return True
        except Exception as exc:
            self.status = PackStatus.ERROR
            self.error_message = f"STIX parsing failed: {exc}"
            log.error("stix_load_failed", error=str(exc))
            return False

    def unload(self) -> bool:
        """
        Clear all in-memory indexes, caches, and adjacency lists.
        """
        self._technique_by_attack_id.clear()
        self._technique_by_uuid.clear()
        self._tactic_by_shortname.clear()
        self._tactic_by_uuid.clear()
        self._group_by_attack_id.clear()
        self._group_by_uuid.clear()
        self._software_by_attack_id.clear()
        self._software_by_uuid.clear()
        self._campaign_by_attack_id.clear()
        self._campaign_by_uuid.clear()
        self._mitigation_by_attack_id.clear()
        self._mitigation_by_uuid.clear()

        self._techniques_by_platform.clear()
        self._techniques_by_tactic.clear()
        self._techniques_by_datasource.clear()
        self._techniques_by_datacomponent.clear()

        self._adj.clear()
        self._rev_adj.clear()
        self._relationship_metadata.clear()

        self.parser = AttackStixParser()
        self.status = PackStatus.UNLOADED
        log.info("stix_pack_unloaded", pack_name=self.metadata.name)
        return True

    def validate_contents(self) -> List[str]:
        """
        Return validation warnings/errors.
        """
        errors = []
        if self.parser.duplicate_ids:
            errors.append(f"Duplicate STIX IDs detected: {len(self.parser.duplicate_ids)}")
        if self.parser.broken_references:
            errors.append(f"Broken relationships/references: {len(self.parser.broken_references)}")
        if self.parser.invalid_ids:
            errors.append(f"Invalid ID format structures: {len(self.parser.invalid_ids)}")
        if self.parser.duplicate_aliases:
            errors.append(f"Duplicate alias declarations: {len(self.parser.duplicate_aliases)}")
        if self.parser.has_cycles:
            errors.append(f"Relationship cycles detected: {len(self.parser.cycle_paths)}")
        if self.parser.orphan_techniques:
            errors.append(f"Orphan techniques (no tactic mapping): {len(self.parser.orphan_techniques)}")
        return errors

    def _download_stix_bundle(self) -> None:
        """Fetch the official Enterprise ATT&CK STIX bundle from MITRE GitHub."""
        log.info("downloading_official_mitre_stix_bundle", url=OFFICIAL_ENTERPRISE_ATTACK_URL)
        req = urllib.request.Request(
            OFFICIAL_ENTERPRISE_ATTACK_URL,
            headers={"User-Agent": "GhostRoute-Agent/1.0"}
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            content = response.read()
        self.stix_path.write_bytes(content)
        log.info("mitre_stix_bundle_saved", path=str(self.stix_path), bytes=len(content))

    def _build_indexes(self) -> None:
        """Populate primary lookups and multi-indexes."""
        # 1. Techniques
        for tech_id, tech in self.parser.techniques.items():
            self._technique_by_uuid[tech_id] = tech
            aid = tech.attack_id
            if aid:
                self._technique_by_attack_id[aid.upper()] = tech

            # Multi-index: Platform
            for plat in tech.x_mitre_platforms:
                self._techniques_by_platform.setdefault(plat.lower(), []).append(tech)

            # Multi-index: Data Source
            for ds in tech.x_mitre_data_sources:
                self._techniques_by_datasource.setdefault(ds.lower(), []).append(tech)

            # Multi-index: Tactic Mappings
            for phase in tech.kill_chain_phases:
                tactic_name = phase.get("phase_name", "").replace("-", " ").lower()
                self._techniques_by_tactic.setdefault(tactic_name, []).append(tech)

        # 2. Tactics
        for tac_id, tac in self.parser.tactics.items():
            self._tactic_by_uuid[tac_id] = tac
            self._tactic_by_shortname[tac.x_mitre_shortname.lower()] = tac

        # 3. Groups
        for grp_id, grp in self.parser.groups.items():
            self._group_by_uuid[grp_id] = grp
            aid = grp.attack_id
            if aid:
                self._group_by_attack_id[aid.upper()] = grp

        # 4. Software
        for sw_id, sw in self.parser.software.items():
            self._software_by_uuid[sw_id] = sw
            aid = sw.attack_id
            if aid:
                self._software_by_attack_id[aid.upper()] = sw

        # 5. Campaigns
        for camp_id, camp in self.parser.campaigns.items():
            self._campaign_by_uuid[camp_id] = camp
            aid = camp.attack_id
            if aid:
                self._campaign_by_attack_id[aid.upper()] = camp

        # 6. Mitigations
        for mit_id, mit in self.parser.mitigations.items():
            self._mitigation_by_uuid[mit_id] = mit
            aid = mit.attack_id
            if aid:
                self._mitigation_by_attack_id[aid.upper()] = mit

    def _build_relationship_graph(self) -> None:
        """Construct the internal directed graph structures using parsed relationship mappings."""
        for rel_id, rel in self.parser.relationships.items():
            if rel.x_mitre_deprecated:
                continue

            src = rel.source_ref
            tgt = rel.target_ref

            self._adj.setdefault(src, set()).add(tgt)
            self._rev_adj.setdefault(tgt, set()).add(src)
            self._relationship_metadata[(src, tgt)] = rel

        # Map data components to techniques via implied links
        for dc_id, dc in self.parser.data_components.items():
            src_ds = dc.x_mitre_data_source_ref
            self._adj.setdefault(src_ds, set()).add(dc_id)
            self._rev_adj.setdefault(dc_id, set()).add(src_ds)

    # =======================================================================
    # Public Query API
    # =======================================================================

    def get_technique(self, attack_id_or_uuid: str) -> Optional[AttackPattern]:
        val = self._technique_by_attack_id.get(attack_id_or_uuid.upper())
        if not val:
            val = self._technique_by_uuid.get(attack_id_or_uuid)
        return val

    def get_tactic(self, shortname_or_uuid: str) -> Optional[Tactic]:
        val = self._tactic_by_shortname.get(shortname_or_uuid.lower())
        if not val:
            val = self._tactic_by_uuid.get(shortname_or_uuid)
        return val

    def get_group(self, attack_id_or_uuid: str) -> Optional[Group]:
        val = self._group_by_attack_id.get(attack_id_or_uuid.upper())
        if not val:
            val = self._group_by_uuid.get(attack_id_or_uuid)
        return val

    def get_campaign(self, attack_id_or_uuid: str) -> Optional[Campaign]:
        val = self._campaign_by_attack_id.get(attack_id_or_uuid.upper())
        if not val:
            val = self._campaign_by_uuid.get(attack_id_or_uuid)
        return val

    def get_software(self, attack_id_or_uuid: str) -> Optional[Software]:
        val = self._software_by_attack_id.get(attack_id_or_uuid.upper())
        if not val:
            val = self._software_by_uuid.get(attack_id_or_uuid)
        return val

    def get_mitigation(self, attack_id_or_uuid: str) -> Optional[Mitigation]:
        val = self._mitigation_by_attack_id.get(attack_id_or_uuid.upper())
        if not val:
            val = self._mitigation_by_uuid.get(attack_id_or_uuid)
        return val

    def get_datasource(self, uuid: str) -> Optional[DataSource]:
        return self.parser.data_sources.get(uuid)

    def get_datacomponent(self, uuid: str) -> Optional[DataComponent]:
        return self.parser.data_components.get(uuid)

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        return self.parser.relationships.get(relationship_id)

    # =======================================================================
    # Graph Traversal APIs
    # =======================================================================

    def find_children(self, node_id: str) -> List[Any]:
        """Find sub-techniques or lower-level components of this node."""
        children = []
        # Find UUID if attack_id supplied
        uuid = self._resolve_uuid(node_id)
        if not uuid:
            return children

        targets = self._adj.get(uuid, set())
        for tgt in targets:
            rel = self._relationship_metadata.get((uuid, tgt))
            if rel and rel.relationship_type == "subtechnique-of":
                resolved = self.lookup_by_uuid(tgt)
                if resolved:
                    children.append(resolved)
        return children

    def find_parent(self, node_id: str) -> Optional[Any]:
        """Find the parent technique of this sub-technique."""
        uuid = self._resolve_uuid(node_id)
        if not uuid:
            return None

        sources = self._rev_adj.get(uuid, set())
        for src in sources:
            rel = self._relationship_metadata.get((src, uuid))
            if rel and rel.relationship_type == "subtechnique-of":
                return self.lookup_by_uuid(src)
        return None

    def find_related(
        self,
        node_id: str,
        relationship_type: Optional[str] = None,
    ) -> List[Any]:
        """Find all related nodes linked to this node."""
        related = []
        uuid = self._resolve_uuid(node_id)
        if not uuid:
            return related

        # Check forward relations
        targets = self._adj.get(uuid, set())
        for tgt in targets:
            rel = self._relationship_metadata.get((uuid, tgt))
            if rel and (relationship_type is None or rel.relationship_type == relationship_type):
                resolved = self.lookup_by_uuid(tgt)
                if resolved:
                    related.append(resolved)

        # Check backward relations
        sources = self._rev_adj.get(uuid, set())
        for src in sources:
            rel = self._relationship_metadata.get((src, uuid))
            if rel and (relationship_type is None or rel.relationship_type == relationship_type):
                resolved = self.lookup_by_uuid(src)
                if resolved:
                    related.append(resolved)

        return related

    def traverse_bfs(self, start_id: str) -> List[str]:
        """Breadth-First Search traversal. Returns list of traversed UUIDs."""
        start_uuid = self._resolve_uuid(start_id)
        if not start_uuid:
            return []

        visited: Set[str] = set()
        queue = deque([start_uuid])
        order: List[str] = []

        while queue:
            curr = queue.popleft()
            if curr not in visited:
                visited.add(curr)
                order.append(curr)
                for neighbor in self._adj.get(curr, set()):
                    if neighbor not in visited:
                        queue.append(neighbor)
        return order

    def traverse_dfs(self, start_id: str) -> List[str]:
        """Depth-First Search traversal. Returns list of traversed UUIDs."""
        start_uuid = self._resolve_uuid(start_id)
        if not start_uuid:
            return []

        visited: Set[str] = set()
        order: List[str] = []

        def dfs(node: str):
            visited.add(node)
            order.append(node)
            for neighbor in self._adj.get(node, set()):
                if neighbor not in visited:
                    dfs(neighbor)

        dfs(start_uuid)
        return order

    def find_shortest_path(self, start_id: str, end_id: str) -> Optional[List[str]]:
        """Find the shortest relationship path between two nodes using BFS."""
        start_uuid = self._resolve_uuid(start_id)
        end_uuid = self._resolve_uuid(end_id)

        if not start_uuid or not end_uuid:
            return None

        if start_uuid == end_uuid:
            return [start_uuid]

        visited: Set[str] = {start_uuid}
        parent_map: Dict[str, str] = {}
        queue = deque([start_uuid])

        while queue:
            curr = queue.popleft()
            if curr == end_uuid:
                break
            for neighbor in self._adj.get(curr, set()):
                if neighbor not in visited:
                    visited.add(neighbor)
                    parent_map[neighbor] = curr
                    queue.append(neighbor)

        if end_uuid not in parent_map:
            return None

        # Reconstruct path
        path = []
        curr = end_uuid
        while curr != start_uuid:
            path.append(curr)
            curr = parent_map[curr]
        path.append(start_uuid)
        path.reverse()
        return path

    def ancestor_lookup(self, node_id: str) -> List[str]:
        """Find all parent/ancestor techniques of this node."""
        uuid = self._resolve_uuid(node_id)
        if not uuid:
            return []

        ancestors = []
        curr = self.find_parent(uuid)
        while curr:
            ancestors.append(curr.id)
            curr = self.find_parent(curr.id)
        return ancestors

    def descendant_lookup(self, node_id: str) -> List[str]:
        """Find all sub-techniques and child components (recursively) of this node."""
        uuid = self._resolve_uuid(node_id)
        if not uuid:
            return []

        descendants = []
        stack = [uuid]
        visited = {uuid}

        while stack:
            curr = stack.pop()
            children = self.find_children(curr)
            for child in children:
                if child.id not in visited:
                    visited.add(child.id)
                    descendants.append(child.id)
                    stack.append(child.id)
        return descendants

    # =======================================================================
    # Multi-Index Query APIs
    # =======================================================================

    def find_by_platform(self, platform: str) -> List[AttackPattern]:
        return self._techniques_by_platform.get(platform.lower(), [])

    def find_by_alias(self, alias: str) -> List[Any]:
        """Find groups or software holding this alias slug."""
        results: List[Any] = []
        q = alias.lower()

        for group in self.parser.groups.values():
            if q in [a.lower() for a in group.x_mitre_aliases]:
                results.append(group)

        for sw in self.parser.software.values():
            if q in [a.lower() for a in sw.x_mitre_aliases]:
                results.append(sw)

        return results

    def find_by_datasource(self, datasource_name: str) -> List[AttackPattern]:
        return self._techniques_by_datasource.get(datasource_name.lower(), [])

    def find_by_datacomponent(self, datacomponent_name: str) -> List[AttackPattern]:
        """Find techniques linked to a data component containing the name."""
        results = []
        q = datacomponent_name.lower()
        for dc in self.parser.data_components.values():
            if q in dc.name.lower():
                # Traverse forward to techniques
                tech_uuids = self._adj.get(dc.id, set())
                for uuid in tech_uuids:
                    tech = self.get_technique(uuid)
                    if tech:
                        results.append(tech)
        return results

    def find_by_tactic(self, tactic_name_or_id: str) -> List[AttackPattern]:
        """Find all techniques mapped to a tactic shortname or ID."""
        tactic_name = tactic_name_or_id.lower()
        if tactic_name.startswith("ta"):
            tactic = self.get_tactic(tactic_name)
            if tactic:
                tactic_name = tactic.x_mitre_shortname.lower()
        
        # Replace dashes
        tactic_name = tactic_name.replace("-", " ")
        return self._techniques_by_tactic.get(tactic_name, [])

    # =======================================================================
    # Search & Autocomplete
    # =======================================================================

    def search(
        self,
        query: str,
        platform: Optional[str] = None,
        technique_only: bool = False,
    ) -> List[Any]:
        """Fuzzy/substring search techniques, tactics, groups, software, and campaigns."""
        results: List[Any] = []
        q = query.lower()

        # Check techniques
        for tech in self.parser.techniques.values():
            if platform and platform.lower() not in [p.lower() for p in tech.x_mitre_platforms]:
                continue
            if (
                q in tech.name.lower()
                or (tech.attack_id and q in tech.attack_id.lower())
                or (tech.description and q in tech.description.lower())
            ):
                results.append(tech)

        if technique_only:
            return results

        # Check software
        for sw in self.parser.software.values():
            if (
                q in sw.name.lower()
                or (sw.attack_id and q in sw.attack_id.lower())
                or (sw.description and q in sw.description.lower())
            ):
                results.append(sw)

        # Check groups
        for grp in self.parser.groups.values():
            if (
                q in grp.name.lower()
                or (grp.attack_id and q in grp.attack_id.lower())
                or (grp.description and q in grp.description.lower())
            ):
                results.append(grp)

        return results

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return prefix autocompletions for quick UI suggestion boxes."""
        suggestions = []
        q = prefix.lower()

        all_objects = (
            list(self.parser.techniques.values())
            + list(self.parser.tactics.values())
            + list(self.parser.groups.values())
            + list(self.parser.software.values())
        )

        for obj in all_objects:
            aid = obj.attack_id or ""
            if obj.name.lower().startswith(q) or aid.lower().startswith(q):
                suggestions.append({
                    "id": aid or obj.id,
                    "name": obj.name,
                    "type": obj.type,
                })
            if len(suggestions) >= 15:
                break
        return suggestions

    # =======================================================================
    # Statistics & Exporter
    # =======================================================================

    def get_statistics(self) -> Dict[str, Any]:
        """Aggregate taxonomy statistics and relationship distributions."""
        num_sub = sum(1 for t in self.parser.techniques.values() if t.is_subtechnique)
        num_tech = len(self.parser.techniques) - num_sub

        num_malware = sum(1 for s in self.parser.software.values() if s.type == "malware")
        num_tools = len(self.parser.software) - num_malware

        # Relationship type distribution
        rel_dist: Dict[str, int] = {}
        for rel in self.parser.relationships.values():
            rel_dist[rel.relationship_type] = rel_dist.get(rel.relationship_type, 0) + 1

        # Platform distribution
        plat_dist: Dict[str, int] = {}
        for t in self.parser.techniques.values():
            for p in t.x_mitre_platforms:
                plat_dist[p] = plat_dist.get(p, 0) + 1

        # Tactic distribution
        tactic_dist: Dict[str, int] = {}
        for name, tech_list in self._techniques_by_tactic.items():
            tactic_dist[name] = len(tech_list)

        return {
            "total_techniques": num_tech,
            "total_subtechniques": num_sub,
            "total_tactics": len(self.parser.tactics),
            "total_groups": len(self.parser.groups),
            "total_campaigns": len(self.parser.campaigns),
            "total_software": len(self.parser.software),
            "total_malware": num_malware,
            "total_tools": num_tools,
            "total_mitigations": len(self.parser.mitigations),
            "total_relationships": len(self.parser.relationships),
            "relationship_distribution": rel_dist,
            "platform_distribution": plat_dist,
            "tactic_distribution": tactic_dist,
        }

    def export_json(self, data_type: str) -> str:
        """Export parsed data lists to JSON string format."""
        if data_type == "techniques":
            data = [t.model_dump() for t in self.parser.techniques.values()]
        elif data_type == "relationships":
            data = [r.model_dump() for r in self.parser.relationships.values()]
        elif data_type == "statistics":
            data = self.get_statistics()
        else:
            raise ValueError(f"Unknown JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_csv(self, data_type: str) -> str:
        """Export parsed data lists to CSV string format."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "techniques":
            writer.writerow(["ATT&CK ID", "Name", "Type", "Platforms", "Tactics"])
            for t in self.parser.techniques.values():
                tactics_str = ";".join([p.get("phase_name", "") for p in t.kill_chain_phases])
                writer.writerow([
                    t.attack_id or "",
                    t.name,
                    "subtechnique" if t.is_subtechnique else "technique",
                    ";".join(t.x_mitre_platforms),
                    tactics_str,
                ])
        elif data_type == "relationships":
            writer.writerow(["Relationship ID", "Type", "Source STIX ID", "Target STIX ID"])
            for r in self.parser.relationships.values():
                writer.writerow([r.id, r.relationship_type, r.source_ref, r.target_ref])
        elif data_type == "statistics":
            stats = self.get_statistics()
            writer.writerow(["Statistic Metric", "Value"])
            for key, val in stats.items():
                if not isinstance(val, dict):
                    writer.writerow([key, val])
        else:
            raise ValueError(f"Unknown CSV export data type: {data_type}")

        return output.getvalue()

    # =======================================================================
    # Helper Resolution Methods
    # =======================================================================

    def lookup_by_attack_id(self, attack_id: str) -> Optional[Any]:
        key = attack_id.upper()
        if key in self._technique_by_attack_id:
            return self._technique_by_attack_id[key]
        if key in self._software_by_attack_id:
            return self._software_by_attack_id[key]
        if key in self._group_by_attack_id:
            return self._group_by_attack_id[key]
        if key in self._campaign_by_attack_id:
            return self._campaign_by_attack_id[key]
        if key in self._mitigation_by_attack_id:
            return self._mitigation_by_attack_id[key]
        return None

    def lookup_by_uuid(self, uuid: str) -> Optional[Any]:
        if uuid in self._technique_by_uuid:
            return self._technique_by_uuid[uuid]
        if uuid in self._tactic_by_uuid:
            return self._tactic_by_uuid[uuid]
        if uuid in self._software_by_uuid:
            return self._software_by_uuid[uuid]
        if uuid in self._group_by_uuid:
            return self._group_by_uuid[uuid]
        if uuid in self._campaign_by_uuid:
            return self._campaign_by_uuid[uuid]
        if uuid in self._mitigation_by_uuid:
            return self._mitigation_by_uuid[uuid]
        return None

    def _resolve_uuid(self, id_or_uuid: str) -> Optional[str]:
        """Helper to get target STIX UUID from either ATT&CK ID or STIX UUID."""
        obj = self.lookup_by_attack_id(id_or_uuid)
        if obj:
            return obj.id
        # Check tactic by shortname
        tac = self.get_tactic(id_or_uuid)
        if tac:
            return tac.id
        # Check if already UUID
        if id_or_uuid in self._technique_by_uuid or id_or_uuid in self._tactic_by_uuid or id_or_uuid in self._software_by_uuid or id_or_uuid in self._group_by_uuid or id_or_uuid in self._campaign_by_uuid or id_or_uuid in self._mitigation_by_uuid:
            return id_or_uuid
        return None

    def list_techniques(self) -> List[AttackPattern]:
        return list(self.parser.techniques.values())

    def list_tactics(self) -> List[Tactic]:
        return list(self.parser.tactics.values())

    def list_groups(self) -> List[Group]:
        return list(self.parser.groups.values())

    def list_campaigns(self) -> List[Campaign]:
        return list(self.parser.campaigns.values())
