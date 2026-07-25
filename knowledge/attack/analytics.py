"""
GhostRoute — MITRE ATT&CK Analytics Engine
"""

from __future__ import annotations

from typing import Dict, Any, List
from .models import AttackBundle, Relationship


class ATTACKAnalytics:
    """
    Performs network topology analysis on the ATT&CK relationship dataset.
    """

    def calculate_analytics(self, bundle: AttackBundle) -> Dict[str, Any]:
        """
        Computes popularity, density, and detection coverage ratios.
        """
        # 1. Technique Popularity (count how many groups or malware use a technique)
        technique_uses: Dict[str, int] = {}
        for rel in bundle.relationships:
            if rel.type == "uses" and rel.target_ref.startswith("attack-pattern"):
                # Source is either malware/tool or intrusion-set
                # Translate target ref if registered (or use raw STIX ID)
                tgt = rel.target_ref
                technique_uses[tgt] = technique_uses.get(tgt, 0) + 1

        # Sort technique popularity
        sorted_popularity = sorted(technique_uses.items(), key=lambda x: x[1], reverse=True)
        top_techniques = [{"technique_id": k, "use_count": v} for k, v in sorted_popularity[:10]]

        # 2. Relationship density (edges/nodes)
        total_nodes = (
            len(bundle.tactics)
            + len(bundle.techniques)
            + len(bundle.mitigations)
            + len(bundle.groups)
            + len(bundle.malware)
            + len(bundle.tools)
            + len(bundle.campaigns)
        )
        density = len(bundle.relationships) / max(total_nodes, 1)

        # 3. Detection coverage (techniques containing detection descriptions)
        tech_with_detection = sum(1 for t in bundle.techniques.values() if t.detection)
        detection_ratio = tech_with_detection / max(len(bundle.techniques), 1)

        return {
            "top_used_techniques": top_techniques,
            "relationship_density": round(density, 3),
            "detection_coverage_ratio": round(detection_ratio, 3),
            "techniques_with_detections": tech_with_detection
        }
