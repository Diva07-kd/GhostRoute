"""
Tests for Attack Path Scoring Heuristics
"""

from datetime import UTC, datetime

from ghostroute.reconstruction.schema import PathHop
from ghostroute.reconstruction.scoring import score_path


def test_path_scoring_relative_ordering():
    """
    Test that path scoring produces expected relative ordering:
      - Path A (high anomaly scores + rule matches + longer) should score higher than Path B.
    """
    h_high_1 = PathHop(
        event_id="evt-1",
        src_entity="A",
        dst_entity="B",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
        event_type="logon",
        rule_match_ids=["rule-psexec"],
        anomaly_score=-0.8,
    )
    h_high_2 = PathHop(
        event_id="evt-2",
        src_entity="B",
        dst_entity="C",
        timestamp=datetime(2026, 7, 1, 10, 5, 0, tzinfo=UTC),
        event_type="process_create",
        rule_match_ids=["rule-wmi", "rule-another"],  # 2 rules matches
        anomaly_score=-0.9,
    )

    h_low_1 = PathHop(
        event_id="evt-3",
        src_entity="X",
        dst_entity="Y",
        timestamp=datetime(2026, 7, 1, 11, 0, 0, tzinfo=UTC),
        event_type="logon",
        rule_match_ids=[],
        anomaly_score=-0.1,
    )
    h_low_2 = PathHop(
        event_id="evt-4",
        src_entity="Y",
        dst_entity="Z",
        timestamp=datetime(2026, 7, 1, 11, 10, 0, tzinfo=UTC),
        event_type="logon",
        rule_match_ids=[],
        anomaly_score=-0.2,
    )

    score_high = score_path([h_high_1, h_high_2])
    score_low = score_path([h_low_1, h_low_2])

    # Assert relative ordering
    assert score_high > score_low
    import pytest
    assert score_high == pytest.approx(0.99047, abs=1e-3)
    assert score_low == pytest.approx(0.92064, abs=1e-3)
