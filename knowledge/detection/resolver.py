"""
GhostRoute — MITRE ATT&CK Object Resolver for Detections
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from .models import CanonicalRule

try:
    from knowledge.attack.pack import MITREAttackKnowledgePack
except ImportError:
    MITREAttackKnowledgePack = None


class DetectionResolver:
    """
    Enriches CanonicalRules dynamically with ATT&CK Technique details, tactics, mitigations, and data components.
    """

    def __init__(self, attack_pack: Optional[MITREAttackKnowledgePack] = None):
        self.attack_pack = attack_pack or (MITREAttackKnowledgePack() if MITREAttackKnowledgePack else None)
        self._attack_loaded = False
        if self.attack_pack:
            try:
                self.attack_pack.initialize()
                self.attack_pack.load()
                self._attack_loaded = True
            except Exception:
                pass

    def enrich_rule(self, rule: CanonicalRule) -> CanonicalRule:
        """
        Enriches canonical rule details using loaded ATT&CK registry.
        """
        if not self._attack_loaded or not self.attack_pack:
            rule.data_sources = [f"Data Source for {t}" for t in rule.mitre_techniques]
            rule.data_components = [f"Component for {t}" for t in rule.mitre_techniques]
            return rule

        techniques_enriched = []
        tactics_enriched = []
        data_sources = []
        data_components = []

        q_service = self.attack_pack.query_service
        for tech_id in rule.mitre_techniques:
            tech_obj = q_service.get_technique(tech_id)
            if tech_obj:
                techniques_enriched.append(tech_obj.id)
                for phase in tech_obj.kill_chain_phases:
                    tactics_enriched.append(phase.phase_name.replace("-", " ").title())
                data_sources.extend(tech_obj.data_sources)
                data_components.extend(tech_obj.data_components)

        rule.mitre_techniques = list(set(techniques_enriched)) if techniques_enriched else rule.mitre_techniques
        rule.mitre_tactics = list(set(tactics_enriched)) if tactics_enriched else rule.mitre_tactics
        rule.data_sources = list(set(data_sources))
        rule.data_components = list(set(data_components))

        return rule
