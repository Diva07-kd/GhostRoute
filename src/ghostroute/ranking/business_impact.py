"""
GhostRoute — Business Impact Model
==================================
Estimates route business impact (Low, Medium, High, Critical) based on asset criticality,
lateral spread, and attack outcome signals.
"""

from __future__ import annotations

from ghostroute.ranking.critical_asset import is_critical_entity


class BusinessImpactModel:
    """
    Computes qualitative Business Impact level for attack paths.
    """

    @staticmethod
    def estimate_impact(
        entities: list[str],
        has_credential_theft: bool = False,
        has_privilege_escalation: bool = False,
        has_exfiltration: bool = False,
        lateral_hops: int = 0,
    ) -> str:
        # Determine if any critical asset is touched
        touches_critical = any(is_critical_entity(ent) for ent in entities)

        # 1. Critical Impact
        if touches_critical and (has_exfiltration or has_credential_theft or has_privilege_escalation):
            return "CRITICAL"
        if has_exfiltration and touches_critical:
            return "CRITICAL"

        # 2. High Impact
        if touches_critical or has_exfiltration:
            return "HIGH"
        if has_privilege_escalation or has_credential_theft or lateral_hops >= 3:
            return "HIGH"

        # 3. Medium Impact
        if lateral_hops >= 1 or has_credential_theft:
            return "MEDIUM"

        # 4. Low Impact
        return "LOW"
