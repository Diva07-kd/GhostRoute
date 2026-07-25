"""
GhostRoute — Uncertainty Estimation
===================================
Quantifies route uncertainty due to sparse telemetry, conflicting evidence, or missing logs.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.confidence.evidence_model import EvidenceItem


class UncertaintyEstimator:
    """
    Estimates uncertainty indicators and penalty multipliers.
    """

    @staticmethod
    def calculate_uncertainty_multiplier(
        items: list[EvidenceItem],
        has_missing_sysmon: bool = False,
        has_missing_firewall: bool = False,
        has_missing_ad: bool = False,
        conflict_ratio: float = 0.0,
    ) -> float:
        """
        Calculates a multiplicative confidence scaling factor (0.0 to 1.0) based on uncertainty.
        - Baseline multiplier: 1.0 (no uncertainty penalty).
        - Subtract 0.15 for missing Sysmon process logs.
        - Subtract 0.10 for missing Firewall/Zeek connection logs.
        - Subtract 0.10 for missing Active Directory authentication logs.
        - Subtract proportional conflict ratio (conflicting evidence).
        - Scale down for sparse items (e.g. if len(items) < 3, apply scale penalty).
        """
        multiplier = 1.0

        if has_missing_sysmon:
            multiplier -= 0.15
        if has_missing_firewall:
            multiplier -= 0.10
        if has_missing_ad:
            multiplier -= 0.10

        multiplier -= (conflict_ratio * 0.20)

        # Telemetry density scale penalty
        if len(items) == 0:
            multiplier = 0.0
        elif len(items) == 1:
            multiplier *= 0.50
        elif len(items) == 2:
            multiplier *= 0.80

        return max(multiplier, 0.10)
