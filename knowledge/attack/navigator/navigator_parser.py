"""
GhostRoute — MITRE ATT&CK Navigator Layer Parser
"""

from __future__ import annotations

from typing import Dict, Any, List


class NavigatorLayerParser:
    """
    Parses colors, scores, comments, and visibility flags from Navigator layers.
    """

    def parse_techniques(self, layer: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extracts technique configurations mapped in the layer JSON.
        """
        techniques = layer.get("techniques", [])
        parsed_techs = []
        
        for tech in techniques:
            parsed_techs.append({
                "technique_id": tech.get("techniqueID", ""),
                "tactic": tech.get("tactic", ""),
                "score": tech.get("score", 0.0),
                "color": tech.get("color", ""),
                "comment": tech.get("comment", ""),
                "enabled": tech.get("enabled", True),
                "metadata": tech.get("metadata", [])
            })
            
        return parsed_techs
