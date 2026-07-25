"""
Unit tests for Attack Path Ranking & Prioritization Engine (APRPE) central ranker.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.reconstruction.schema import AttackPath, PathHop
from ghostroute.ranking.route_ranker import AttackPathRanker


def test_route_ranker_priority_flow():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    # 1. Path A (high value, touches DC admin server, more hops)
    h_a1 = PathHop(
        event_id="e1",
        src_entity="attacker",
        dst_entity="DC-HOST",
        timestamp=base_time,
        event_type="logon",
        rule_match_ids=["rule-psexec"],
        anomaly_score=-0.95,
        campaign_link_probability=0.90,
    )
    h_a2 = PathHop(
        event_id="e2",
        src_entity="DC-HOST",
        dst_entity="backup-srv",
        timestamp=base_time,
        event_type="network_connection",
        rule_match_ids=["rule-ftp"],
        anomaly_score=-0.90,
        campaign_link_probability=0.85,
    )
    p_a = AttackPath.build([h_a1, h_a2], 0.96, "goad")

    # 2. Path B (low value, single hop, normal entities)
    h_b1 = PathHop(
        event_id="e3",
        src_entity="host-x",
        dst_entity="host-y",
        timestamp=base_time,
        event_type="logon",
        rule_match_ids=[],
        anomaly_score=-0.50,
        campaign_link_probability=0.50,
    )
    p_b = AttackPath.build([h_b1], 0.40, "goad")

    # Run ranker
    ranked = AttackPathRanker.rank_and_prioritize([p_a, p_b], limit=5)

    assert len(ranked) == 2
    assert ranked[0].route_rank == 1
    assert ranked[0].business_impact in ["HIGH", "CRITICAL"]
    assert "DC-HOST" in str(ranked[0].hops[0].dst_entity)
