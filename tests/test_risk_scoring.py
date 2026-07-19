"""
Tests for Risk Scoring metrics and boundaries
"""

from datetime import datetime, timezone

from ghostroute.evidence.schema import HopEvidence
from ghostroute.evidence.risk_scoring import calculate_risk_score


def test_risk_scoring_directional_and_tiers():
    h1 = HopEvidence(
        event_id="evt-1",
        src_entity="A",
        dst_entity="B",
        timestamp=datetime(2026, 7, 19, 10, 0, 0, tzinfo=timezone.utc),
        ml_agreement="rule_only",
        anomaly_score=-0.2,
    )
    h2 = HopEvidence(
        event_id="evt-2",
        src_entity="B",
        dst_entity="C",
        timestamp=datetime(2026, 7, 19, 10, 5, 0, tzinfo=timezone.utc),
        ml_agreement="disagrees",
        anomaly_score=-0.3,
    )

    # 1. Base case: 2 hops, low anomaly, no agreement
    score1, tier1 = calculate_risk_score([h1, h2])
    # anomaly_term = 0.25 * 30 = 7.5
    # agreement_term = 0
    # diversity_term = 0
    # length_term = 2 * 4 = 8
    # Total = 15.5 => "low" tier
    assert score1 == 15.5
    assert tier1 == "low"

    # 2. Add ML agreement and predicted technique to check directional increases
    h1_agreed = HopEvidence(
        event_id="evt-1",
        src_entity="A",
        dst_entity="B",
        timestamp=datetime(2026, 7, 19, 10, 0, 0, tzinfo=timezone.utc),
        ml_agreement="agrees",
        ml_predicted_technique="T1047",
        anomaly_score=-0.8,  # highly anomalous
    )
    h2_agreed = HopEvidence(
        event_id="evt-2",
        src_entity="B",
        dst_entity="C",
        timestamp=datetime(2026, 7, 19, 10, 5, 0, tzinfo=timezone.utc),
        ml_agreement="agrees",
        ml_predicted_technique="T1021.006",  # diverse technique
        anomaly_score=-0.9,  # highly anomalous
    )

    score2, tier2 = calculate_risk_score([h1_agreed, h2_agreed])
    # anomaly_term = 0.85 * 30 = 25.5
    # agreement_term = 1.0 * 40 = 40.0
    # diversity_term = 2 techniques * 10 = 20.0
    # length_term = 2 * 4 = 8.0
    # Total = 25.5 + 40 + 20 + 8 = 93.5 => "critical" tier (>= 85.0)
    assert score2 == 93.5
    assert tier2 == "critical"
