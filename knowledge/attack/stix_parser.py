"""
GhostRoute — MITRE ATT&CK STIX Object Parser
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from .models import (
    Reference,
    KillChainPhase,
    AttackTactic,
    Technique,
    SubTechnique,
    Mitigation,
    ThreatGroup,
    Malware,
    Tool,
    Campaign,
    DataSource,
    DataComponent,
    Asset,
    Relationship,
    AttackBundle,
    AttackVersion
)


class STIXParser:
    """
    Parses STIX 2.1 schemas into typed Pydantic models.
    """

    def parse_references(self, refs_raw: Optional[List[Dict[str, Any]]]) -> List[Reference]:
        """
        Parses external references list.
        """
        if not refs_raw:
            return []
        res = []
        for ref in refs_raw:
            res.append(Reference(
                source_name=ref.get("source_name", ""),
                description=ref.get("description"),
                url=ref.get("url"),
                external_id=ref.get("external_id")
            ))
        return res

    def parse_kill_chains(self, chains_raw: Optional[List[Dict[str, Any]]]) -> List[KillChainPhase]:
        """
        Parses kill chain stages.
        """
        if not chains_raw:
            return []
        res = []
        for ch in chains_raw:
            res.append(KillChainPhase(
                kill_chain_name=ch.get("kill_chain_name", ""),
                phase_name=ch.get("phase_name", "")
            ))
        return res

    def parse_tactic(self, obj: Dict[str, Any]) -> AttackTactic:
        return AttackTactic(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description", ""),
            short_name=obj.get("x_mitre_shortname", ""),
            references=self.parse_references(obj.get("external_references"))
        )

    def parse_technique(self, obj: Dict[str, Any]) -> Technique:
        # Determine if parent_id exists (for subtechniques)
        parent_id = None
        is_sub = obj.get("x_mitre_is_subtechnique", False)
        
        mitre_id = self._get_mitre_id(obj)
        if is_sub and "." in mitre_id:
            parent_id = mitre_id.split(".")[0]

        t_class = SubTechnique if is_sub else Technique
        
        return t_class(
            id=mitre_id,
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description", ""),
            platforms=obj.get("x_mitre_platforms", []),
            permissions_required=obj.get("x_mitre_permissions_required", []),
            detection=obj.get("x_mitre_detection"),
            data_sources=obj.get("x_mitre_data_sources", []),
            data_components=[],
            defense_bypass=obj.get("x_mitre_defense_bypass", []),
            impact=obj.get("x_mitre_impact"),
            collection=obj.get("x_mitre_collection"),
            command_examples=[],
            references=self.parse_references(obj.get("external_references")),
            kill_chain_phases=self.parse_kill_chains(obj.get("kill_chain_phases")),
            parent_id=parent_id,
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False),
            revoked_by=None
        )

    def parse_mitigation(self, obj: Dict[str, Any]) -> Mitigation:
        return Mitigation(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description", ""),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_group(self, obj: Dict[str, Any]) -> ThreatGroup:
        return ThreatGroup(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description"),
            aliases=obj.get("aliases", []),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_malware(self, obj: Dict[str, Any]) -> Malware:
        return Malware(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description"),
            platforms=obj.get("x_mitre_platforms", []),
            aliases=obj.get("x_mitre_aliases", []),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_tool(self, obj: Dict[str, Any]) -> Tool:
        return Tool(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description"),
            platforms=obj.get("x_mitre_platforms", []),
            aliases=obj.get("x_mitre_aliases", []),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_campaign(self, obj: Dict[str, Any]) -> Campaign:
        return Campaign(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description"),
            aliases=obj.get("aliases", []),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_data_source(self, obj: Dict[str, Any]) -> DataSource:
        return DataSource(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description"),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_data_component(self, obj: Dict[str, Any]) -> DataComponent:
        return DataComponent(
            id=obj.get("id", ""),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description"),
            data_source_id=obj.get("x_mitre_data_source_ref", ""),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_asset(self, obj: Dict[str, Any]) -> Asset:
        return Asset(
            id=self._get_mitre_id(obj),
            stix_id=obj.get("id", ""),
            name=obj.get("name", ""),
            description=obj.get("description"),
            platforms=obj.get("x_mitre_platforms", []),
            references=self.parse_references(obj.get("external_references")),
            deprecated=obj.get("x_mitre_deprecated", False) or obj.get("deprecated", False),
            revoked=obj.get("revoked", False)
        )

    def parse_relationship(self, obj: Dict[str, Any]) -> Relationship:
        return Relationship(
            id=obj.get("id", ""),
            type=obj.get("relationship_type", ""),
            source_ref=obj.get("source_ref", ""),
            target_ref=obj.get("target_ref", ""),
            description=obj.get("description"),
            references=self.parse_references(obj.get("external_references"))
        )

    def _get_mitre_id(self, obj: Dict[str, Any]) -> str:
        """
        Extracts the ATT&CK/MITRE reference ID (e.g. T1566.001, TA0001, M1049, G0016).
        Falls back to raw STIX ID.
        """
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and "external_id" in ref:
                return ref["external_id"]
        return obj.get("id", "")
