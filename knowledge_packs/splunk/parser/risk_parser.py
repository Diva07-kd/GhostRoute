"""
GhostRoute — Splunk Rule Risk Parser
======================================
Parses risk, impact, and confidence metrics from Splunk detection definitions.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.splunk.models import SplunkRisk


class SplunkRiskParser:
    """Parses risk metrics block."""

    def parse_risk(self, data: Dict[str, Any]) -> SplunkRisk:
        tags = data.get("tags", {})
        
        # Risk score calculation inside Splunk: confidence * impact / 100
        confidence = int(tags.get("confidence", 50))
        impact = int(tags.get("impact", 50))
        
        calculated_risk = int((confidence * impact) / 100)

        # Override if explicitly set in raw fields
        risk_score = tags.get("risk_score", calculated_risk)

        return SplunkRisk(
            risk_score=int(risk_score),
            impact=impact,
            confidence=confidence,
        )
