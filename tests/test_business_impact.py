"""
Unit tests for Business Impact model estimation.
"""

from __future__ import annotations

from ghostroute.ranking.business_impact import BusinessImpactModel


def test_business_impact_levels():
    # 1. Critical impact: Traverses domain controller + exfiltration
    imp_crit = BusinessImpactModel.estimate_impact(
        entities=["workstation-1", "DC-01"],
        has_exfiltration=True,
    )
    assert imp_crit == "CRITICAL"

    # 2. High impact: Traverses database server or lateral hops >= 3
    imp_high = BusinessImpactModel.estimate_impact(
        entities=["host-a", "db-prod"],
        has_exfiltration=False,
    )
    assert imp_high == "HIGH"

    # 3. Medium impact: Normal lateral spread
    imp_med = BusinessImpactModel.estimate_impact(
        entities=["host-a", "host-b"],
        lateral_hops=2,
    )
    assert imp_med == "MEDIUM"

    # 4. Low impact: Single local action on ordinary workstation
    imp_low = BusinessImpactModel.estimate_impact(
        entities=["workstation-abc"],
        lateral_hops=0,
    )
    assert imp_low == "LOW"
