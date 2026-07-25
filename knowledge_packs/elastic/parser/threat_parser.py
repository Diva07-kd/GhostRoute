"""
GhostRoute — Elastic Rule Threat Parser
=========================================
Parses MITRE ATT&CK threat mapping structures inside Elastic detection rules.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from knowledge_packs.elastic.models import ElasticTactic, ElasticTechnique, ElasticThreat


class ElasticThreatParser:
    """Parses MITRE ATT&CK threat blocks from raw rule YAML/TOML."""

    def parse_threats(self, threat_data: List[Dict[str, Any]]) -> Tuple[List[ElasticThreat], List[str], List[str]]:
        threats: List[ElasticThreat] = []
        attack_techniques: List[str] = []
        attack_tactics: List[str] = []

        if not threat_data:
            return [], [], []

        for item in threat_data:
            framework = item.get("framework", "MITRE ATT&CK")
            
            # Map Tactic
            tac_data = item.get("tactic", {})
            tactic = ElasticTactic(
                id=str(tac_data.get("id", "")),
                name=str(tac_data.get("name", "")),
                reference=tac_data.get("reference"),
            )
            if tactic.name:
                attack_tactics.append(tactic.name)

            # Map Techniques
            techniques_list: List[ElasticTechnique] = []
            tech_items = item.get("technique", [])
            for tech_item in tech_items:
                tech = ElasticTechnique(
                    id=str(tech_item.get("id", "")),
                    name=str(tech_item.get("name", "")),
                    reference=tech_item.get("reference"),
                    subtechniques=[
                        str(sub.get("id"))
                        for sub in tech_item.get("subtechnique", [])
                        if sub.get("id")
                    ],
                )
                techniques_list.append(tech)
                if tech.id:
                    attack_techniques.append(tech.id)
                attack_techniques.extend(tech.subtechniques)

            threats.append(ElasticThreat(
                framework=framework,
                tactic=tactic,
                techniques=techniques_list,
            ))

        return threats, sorted(list(set(attack_techniques))), sorted(list(set(attack_tactics)))
