"""
Unit tests for GhostRoute FeatureStore
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ghostroute.detection.schema import AnomalyScore, DetectionResult
from ghostroute.features.feature_store import FeatureStore
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


@pytest.fixture
def tmp_store(tmp_path: Path) -> FeatureStore:
    db_path = tmp_path / "test_store.db"
    return FeatureStore(db_path)


def test_feature_store_initialization(tmp_store: FeatureStore):
    stats = tmp_store.get_stats()
    assert stats["entity_count"] == 0
    assert stats["alert_count"] == 0


def test_update_from_event(tmp_store: FeatureStore):
    ev = CanonicalEvent(
        event_id="e1",
        source_type="goad",
        timestamp=datetime(2024, 1, 15, 9, 30, tzinfo=UTC),
        event_type=EventType.logon,
        src_entity="alice",
        dst_entity="dc01",
        process_name="cmd.exe",
    )
    tmp_store.update_from_event(ev)

    profile = tmp_store.get_entity_profile("alice")
    assert profile is not None
    assert profile["total_events"] == 1
    assert profile["known_dst_entities"] == ["dc01"]
    assert profile["known_processes"] == ["cmd.exe"]
    assert profile["login_hour_hist"][9] == 1


def test_update_from_detection(tmp_store: FeatureStore):
    ev = CanonicalEvent(
        event_id="e2",
        source_type="goad",
        timestamp=datetime(2024, 1, 15, 10, 0, tzinfo=UTC),
        event_type=EventType.logon,
        src_entity="bob",
        dst_entity="dc02",
    )
    det = DetectionResult(
        event_id="e2",
        timestamp=datetime(2024, 1, 15, 10, 0, tzinfo=UTC),
        src_entity="bob",
        is_flagged=True,
        anomaly_score=AnomalyScore(event_id="e2", raw_score=0.85, is_anomalous=True),
        confidence_score=0.85,
        kill_chain_stage="Execution",
    )

    tmp_store.update_from_detection(ev, det)
    risk = tmp_store.get_entity_risk_score("bob")
    assert risk > 0.0

    history = tmp_store.get_alert_history("bob")
    assert len(history) == 1
    assert history[0]["confidence_score"] == 0.85
