"""
GhostRoute — Severity & Risk Scoring Engine
=============================================
Calculates global incident severity, priorities, and composite risk metrics.
"""

from __future__ import annotations

from typing import List, Tuple
from incident_builder.models import AffectedAsset


class SeverityEngine:
    """
    Evaluates business criticality, maximum path risks, and maps priority strings.
    """

    def calculate_severity_and_risk(
        self,
        assets: List[AffectedAsset],
        max_path_risk: float
    ) -> Tuple[str, str, float]:
        """Compute severity, priority, and overall risk rating."""
        
        # Determine highest asset criticality
        criticality_ranks = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        max_asset_rank = 0
        for asset in assets:
            rank = criticality_ranks.get(asset.criticality, 1)
            max_asset_rank = max(max_asset_rank, rank)

        # Baseline risk rating
        composite_risk = max_path_risk

        # Adjust composite risk based on asset counts (up to +15 max)
        asset_modifier = min(len(assets) * 1.5, 15.0)
        composite_risk += asset_modifier
        composite_risk = min(max(composite_risk, 0.0), 100.0)

        # Map to severity/priority
        if max_asset_rank >= 4 or composite_risk >= 80.0:
            severity = "critical"
            priority = "immediate"
        elif max_asset_rank >= 3 or composite_risk >= 60.0:
            severity = "high"
            priority = "high"
        elif composite_risk >= 30.0:
            severity = "medium"
            priority = "medium"
        else:
            severity = "low"
            priority = "low"

        return severity, priority, composite_risk
