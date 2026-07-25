"""
Unit tests for Dynamic Temporal Graph Attention Network (T-GAT) Scorer.
"""

from datetime import UTC, datetime, timedelta

import networkx as nx

from ghostroute.graph.build import build_graph
from ghostroute.graph.tgat_scorer import TemporalGatScorer, _compute_temporal_decay
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_temporal_decay_computation() -> None:
    now = datetime.now(UTC)

    # Same time -> decay weight = 1.0
    w_same = _compute_temporal_decay(now, now, decay_rate=0.5)
    assert abs(w_same - 1.0) < 1e-5

    # String ISO timestamp parsing check
    iso_now = now.isoformat()
    iso_1h = (now + timedelta(hours=1)).isoformat()
    w_iso = _compute_temporal_decay(iso_now, iso_1h, decay_rate=0.5)
    assert 0.60 < w_iso < 0.61

    # 24 hours gap -> decay weight should be very small
    t_24h = now + timedelta(hours=24)
    w_24h = _compute_temporal_decay(now, t_24h, decay_rate=0.5)
    assert w_24h < 1e-4

    # None timestamps -> neutral weight 1.0
    assert _compute_temporal_decay(None, now) == 1.0


def test_tgat_scorer_temporal_graph() -> None:
    G = nx.DiGraph()
    G.add_node("U1", rule_match_count=2, is_flagged=True, off_hours_ratio=0.8)
    G.add_node("H1", rule_match_count=0, is_flagged=False)
    G.add_node("H2", rule_match_count=3, is_flagged=True)

    now = datetime.now(UTC)
    G.add_edge("U1", "H1", timestamp=now, target_timestamp=now + timedelta(minutes=2))
    G.add_edge("H1", "H2", timestamp=now, target_timestamp=now + timedelta(minutes=5))

    scorer = TemporalGatScorer(decay_rate=0.5, seed=42)
    detection_scores = {"U1": 0.8, "H1": 0.1, "H2": 0.9}

    scores = scorer.score_temporal_graph(G, detection_scores=detection_scores)

    assert isinstance(scores, dict)
    assert len(scores) == 3
    for node in ["U1", "H1", "H2"]:
        assert node in scores
        assert 0.0 <= scores[node] <= 1.0


def test_tgat_scorer_with_multidigraph() -> None:
    now = datetime.now(UTC)
    e1 = CanonicalEvent(
        event_id="e1",
        timestamp=now,
        source_type="lanl",
        src_entity="U6",
        dst_entity="H10",
        event_type=EventType.logon,
    )
    e2 = CanonicalEvent(
        event_id="e2",
        timestamp=now + timedelta(minutes=3),
        source_type="lanl",
        src_entity="H10",
        dst_entity="DC1",
        event_type=EventType.process_create,
    )

    multigraph = build_graph([e1, e2])
    scorer = TemporalGatScorer(decay_rate=0.5, seed=42)
    scores = scorer.score_temporal_graph(multigraph)

    assert len(scores) == 3
    for node in ["U6", "H10", "DC1"]:
        assert node in scores
        assert 0.0 <= scores[node] <= 1.0
