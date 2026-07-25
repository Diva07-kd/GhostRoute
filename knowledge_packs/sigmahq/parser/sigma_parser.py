"""
GhostRoute — SigmaHQ Rule Parser
==================================
Parses raw YAML rules and translates tags, logsources, and selections into SigmaRule models.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
import yaml

from knowledge_packs.sigmahq.models import SigmaDetection, SigmaLogSource, SigmaRule


class SigmaRuleParser:
    """
    Parser translating raw YAML dictionaries into normalized SigmaRule models.
    """

    def parse_yaml(self, raw_yaml: str) -> SigmaRule:
        """Parse raw YAML string into a SigmaRule Pydantic instance."""
        data = yaml.safe_load(raw_yaml)
        if not data:
            raise ValueError("YAML parsing yielded empty result.")

        return self.parse_dict(data)

    def parse_dict(self, data: Dict[str, Any]) -> SigmaRule:
        """Parse dictionary dataset directly."""
        # 1. Map Log Source
        ls_data = data.get("logsource", {})
        logsource = SigmaLogSource(
            category=ls_data.get("category"),
            product=ls_data.get("product"),
            service=ls_data.get("service"),
        )

        # 2. Map Detection Selections and Condition
        det_data = data.get("detection", {})
        condition = det_data.get("condition", "")
        selections = {k: v for k, v in det_data.items() if k != "condition"}
        
        detection = SigmaDetection(
            selections=selections,
            condition=condition,
        )

        # 3. Resolve ATT&CK Mappings from tags
        tags = data.get("tags", [])
        attack_techniques = []
        attack_tactics = []
        for tag in tags:
            tag_lower = tag.lower()
            if tag_lower.startswith("attack.t") and len(tag_lower) >= 11:
                # Extract technique (e.g. attack.t1105 -> T1105)
                tech_id = tag_lower.split(".")[-1].upper()
                attack_techniques.append(tech_id)
            elif tag_lower.startswith("attack."):
                # Extract tactic name (e.g. attack.defense_evasion -> Defense Evasion)
                tactic_name = tag_lower.split(".", 1)[1].replace("_", " ").title()
                attack_tactics.append(tactic_name)

        return SigmaRule(
            id=str(data.get("id", "")),
            title=str(data.get("title", "Untitled Rule")),
            status=str(data.get("status", "experimental")),
            description=str(data.get("description", "No description provided.")),
            author=data.get("author"),
            date=str(data.get("date", "")),
            modified=str(data.get("modified", "")),
            level=str(data.get("level", "medium")),
            logsource=logsource,
            detection=detection,
            falsepositives=data.get("falsepositives", []),
            references=data.get("references", []),
            tags=tags,
            attack_techniques=attack_techniques,
            attack_tactics=attack_tactics,
        )
