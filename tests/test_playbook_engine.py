"""
Unit tests for GhostRoute Autonomous SOAR PlaybookEngine & Honeytokens.
"""

from datetime import UTC, datetime

from ghostroute.detection.schema import AnomalyScore, DetectionResult
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from ghostroute.soar.playbook_engine import PlaybookEngine


def test_soar_honeytoken_trigger() -> None:
    engine = PlaybookEngine(honeytokens={"svc_krbtgt_fake"})

    event = CanonicalEvent(
        event_id="evt-honey-1",
        timestamp=datetime.now(UTC),
        source_type="lanl",
        src_entity="svc_krbtgt_fake",
        event_type=EventType.process_create,
    )

    det_res = DetectionResult(
        event_id="evt-honey-1",
        timestamp=datetime.now(UTC),
        src_entity="svc_krbtgt_fake",
        dst_entity=None,
        rule_matches=[],
        anomaly_score=AnomalyScore(event_id="evt-honey-1", raw_score=0.1, is_anomalous=False),
        campaign_link_prediction=None,
        is_flagged=False,
        confidence_score=0.10,
    )

    actions = engine.evaluate_and_execute(det_res, event)

    assert len(actions) >= 1
    assert det_res.confidence_score == 1.0
    assert det_res.severity == "CRITICAL"
    assert actions[0].action_type == "HONEYTOKEN_ALERT"


def test_soar_high_confidence_isolation() -> None:
    engine = PlaybookEngine(auto_contain_confidence_threshold=0.80)

    det_res = DetectionResult(
        event_id="evt-high-1",
        timestamp=datetime.now(UTC),
        src_entity="U6",
        dst_entity="H10",
        rule_matches=[],
        anomaly_score=AnomalyScore(event_id="evt-high-1", raw_score=0.9, is_anomalous=True),
        campaign_link_prediction=None,
        is_flagged=True,
        confidence_score=0.88,
        severity="HIGH",
    )

    actions = engine.evaluate_and_execute(det_res)

    assert len(actions) == 2
    action_types = {a.action_type for a in actions}
    assert "ISOLATE_AD_ACCOUNT" in action_types
    assert "CONTAIN_HOST_FIREWALL" in action_types
