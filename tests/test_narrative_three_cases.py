"""
Tests for narrative phrasing across agreement cases (Constraint 2)
"""

from datetime import UTC, datetime

from ghostroute.evidence.narrative import generate_narrative
from ghostroute.evidence.schema import HopEvidence


def test_narrative_case_phrasings():
    # 1. Agrees case
    h1 = HopEvidence(
        event_id="evt-agrees",
        src_entity="A",
        dst_entity="B",
        timestamp=datetime(2026, 7, 19, 10, 0, 0, tzinfo=UTC),
        ml_agreement="agrees",
        campaign_link_probability=0.85,
    )

    # 2. Disagrees case
    h2 = HopEvidence(
        event_id="evt-disagrees",
        src_entity="B",
        dst_entity="C",
        timestamp=datetime(2026, 7, 19, 10, 5, 0, tzinfo=UTC),
        rule_match_ids=["rule-1"],
        ml_agreement="disagrees",
        campaign_link_probability=0.10,
    )

    # 3. Anomaly-only case
    h3 = HopEvidence(
        event_id="evt-anomaly",
        src_entity="C",
        dst_entity="D",
        timestamp=datetime(2026, 7, 19, 10, 10, 0, tzinfo=UTC),
        ml_agreement="anomaly_only",
        anomaly_score=-0.45,
    )

    # Agrees narrative check
    n1 = generate_narrative("A", "B", 0.0, "high", [h1])
    assert "agreed on this threat campaign continuity" in n1
    assert "link probability: 0.85" in n1

    # Disagrees narrative check
    n2 = generate_narrative("B", "C", 0.0, "medium", [h2])
    assert "CCM transition model disagreed, scoring campaign link continuity low" in n2
    assert "flagged by rule(s) [rule-1]" in n2

    # Anomaly only check
    n3 = generate_narrative("C", "D", 0.0, "medium", [h3])
    assert "anomalous activity was detected" in n3
    assert "anomaly score: -0.45" in n3
