"""
GhostRoute — MITRE ATT&CK Navigator Layer Exporter
"""

from __future__ import annotations

import json
from typing import Dict, Any, List


class NavigatorLayerExporter:
    """
    Serializes technique score listings into standard MITRE Navigator layer JSON structures.
    """

    def export_layer(
        self,
        name: str,
        description: str,
        domain: str,
        version: str,
        techniques: List[Dict[str, Any]],
        gradient_colors: Optional[List[str]] = None
    ) -> str:
        """
        Builds the standard Navigator v4 JSON layout.
        """
        layer = {
            "name": name,
            "version": "4.3",
            "domain": domain,
            "description": description,
            "filters": {
                "platforms": ["windows", "linux", "macos"]
            },
            "sorting": 0,
            "viewMode": 0,
            "hideDisabled": False,
            "gradient": {
                "colors": gradient_colors or ["#ff6666", "#ffe6e6", "#66ff66"],
                "minValue": 0,
                "maxValue": 100
            },
            "techniques": [
                {
                    "techniqueID": t["technique_id"],
                    "tactic": t.get("tactic", ""),
                    "score": t.get("score", 0.0),
                    "color": t.get("color", ""),
                    "comment": t.get("comment", ""),
                    "enabled": t.get("enabled", True),
                    "metadata": t.get("metadata", [])
                }
                for t in techniques
            ],
            "showTacticRowBackground": False,
            "tacticRowBackground": "#dddddd",
            "selectTechniquesAcrossTactics": True,
            "selectSubtechniquesWithParent": False
        }
        return json.dumps(layer, indent=2)
