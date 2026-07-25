"""
GhostRoute — MITRE ATT&CK Navigator Layer Builder
"""

from __future__ import annotations

from typing import Dict, List, Any
from .navigator_exporter import NavigatorLayerExporter


class NavigatorLayerBuilder:
    """
    Constructs custom color-coded technique coverage reports for the ATT&CK Navigator.
    """

    def __init__(self):
        self.exporter = NavigatorLayerExporter()

    def build_coverage_layer(
        self,
        layer_name: str,
        layer_description: str,
        technique_scores: Dict[str, float]
    ) -> str:
        """
        Maps scores (0-100) to heat map layers.
        """
        tech_list = []
        for tid, score in technique_scores.items():
            # Calculate color interpolation: high is green, low is red
            color = self._interpolate_color(score)
            tech_list.append({
                "technique_id": tid,
                "score": score,
                "color": color,
                "comment": f"Coverage score: {score}%",
                "enabled": True
            })

        return self.exporter.export_layer(
            name=layer_name,
            description=layer_description,
            domain="mitre-attack",
            version="15.1",
            techniques=tech_list
        )

    def _interpolate_color(self, score: float) -> str:
        """
        Interpolates hex colors from red (#ff0000) at 0 to green (#00ff00) at 100.
        """
        score = max(0.0, min(100.0, score))
        if score < 50:
            # Red to Yellow
            r = 255
            g = int((score / 50.0) * 255)
        else:
            # Yellow to Green
            r = int(((100.0 - score) / 50.0) * 255)
            g = 255
        return f"#{r:02x}{g:02x}00"
