"""
Tests for Evidence schema structures and Pydantic validation
"""

from datetime import UTC, datetime

from ghostroute.evidence.schema import EvidencePacket, HopEvidence, ObservedEvent, DetectionEvidence


def test_hop_evidence_validation():
    obs = ObservedEvent(
        event_id="evt-01",
        src_entity="alice",
        dst_entity="WORKSTATION1",
        timestamp="2026-07-19T10:00:00+00:00",
        event_type="logon",
    )
    evid = DetectionEvidence(
        rule_match_ids=["rule-1"],
        rule_derived_technique="T1047",
        campaign_link_probability=0.92,
        transition_confidence=0.85,
        anomaly_score=-0.75,
        confidence_score=0.90,
        ml_agreement="agrees",
        shap_top_features=[{"feature_name": "process_prior_count", "shap_value": 0.35}],
    )
    hop = HopEvidence(
        event_id="evt-01",
        src_entity="alice",
        dst_entity="WORKSTATION1",
        timestamp="2026-07-19T10:00:00+00:00",
        rule_match_ids=["rule-1"],
        rule_derived_technique="T1047",
        ml_agreement="agrees",
        shap_top_features=[{"feature_name": "process_prior_count", "shap_value": 0.35}],
        observed_event=obs,
        detection_evidence=evid,
    )
    assert hop.timestamp.tzinfo == UTC
    assert hop.ml_agreement == "agrees"
    assert len(hop.shap_top_features) == 1
    assert hop.shap_top_features[0]["feature_name"] == "process_prior_count"
    assert hop.observed_event.event_type == "logon"
    assert hop.detection_evidence.campaign_link_probability == 0.92


def test_evidence_packet_serialization():
    hop = HopEvidence(
        event_id="evt-01",
        src_entity="alice",
        dst_entity="WORKSTATION1",
        timestamp=datetime(2026, 7, 19, 10, 0, 0, tzinfo=UTC),
        ml_agreement="rule_only",
    )
    packet = EvidencePacket(
        path_id="path-sha-1234",
        hops=[hop],
        attack_techniques_observed=[
            {"technique_id": "T1047", "name": "Windows Management Instrumentation", "tactic": "Execution"}
        ],
        risk_score=75.5,
        risk_tier="high",
        narrative="Entry point was alice. Terminal point was WORKSTATION1.",
        entry_point="alice",
        terminal_point="WORKSTATION1",
        time_span_seconds=0.0,
    )
    assert packet.risk_tier == "high"
    assert packet.hops[0].event_id == "evt-01"
    assert packet.attack_techniques_observed[0]["technique_id"] == "T1047"
