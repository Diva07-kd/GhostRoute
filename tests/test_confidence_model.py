"""
Unit tests for the PECM central confidence model.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.reconstruction.schema import PathHop
from ghostroute.confidence.evidence_model import EvidenceItem
from ghostroute.confidence.confidence_model import ProbabilisticEvidenceConfidenceModel


def test_pecm_evaluates_correct_score():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    h1 = PathHop(
        event_id="e1",
        src_entity="A",
        dst_entity="B",
        timestamp=base_time,
        event_type="logon",
        rule_match_ids=["r1"],
        campaign_link_probability=0.90,
        transition_confidence=0.85,
    )
    h2 = PathHop(
        event_id="e2",
        src_entity="B",
        dst_entity="C",
        timestamp=base_time,
        event_type="network_connection",
        rule_match_ids=[],
        campaign_link_probability=0.80,
        transition_confidence=0.80,
    )

    ev1 = EvidenceItem.build("ev1", "logon", "sigma", base_time, "A", confidence=1.0)
    
    res = ProbabilisticEvidenceConfidenceModel.evaluate_route_confidence(
        hops=[h1, h2],
        evidence_items=[ev1],
    )

    assert 0.0 <= res["route_confidence"] <= 1.0
    assert "evidence_confidence" in res["components"]
    assert "breakdown" in res
    assert "narrative" in res
