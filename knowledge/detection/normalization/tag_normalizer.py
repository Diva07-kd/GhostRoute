"""
GhostRoute — Tag Normalizer
"""

from __future__ import annotations

import re
from typing import Dict, Any, List, Set, Tuple


class TagNormalizer:
    """
    Standardizes rule tags and extracts MITRE technique and tactic mappings.
    """

    def normalize_tags(self, tags: List[str]) -> Tuple[List[str], List[str], List[str]]:
        """
        Returns (normalized_tags, mitre_techniques, mitre_tactics)
        """
        normalized_tags: List[str] = []
        mitre_techniques: Set[str] = set()
        mitre_tactics: Set[str] = set()

        for tag in tags:
            tag_clean = tag.strip().lower()
            normalized_tags.append(tag_clean)
            
            tech_match = re.search(r"t\d{4}(?:\.\d{3})?", tag_clean)
            if tech_match:
                mitre_techniques.add(tech_match.group(0).upper())

            if tag_clean.startswith("attack."):
                tactic_candidate = tag_clean.split("attack.")[-1]
                if not re.match(r"^t\d{4}", tactic_candidate):
                    tactic_formatted = tactic_candidate.replace("_", " ").title()
                    mitre_tactics.add(tactic_formatted)

        return normalized_tags, list(mitre_techniques), list(mitre_tactics)
