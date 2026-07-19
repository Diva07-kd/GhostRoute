"""
Integration tests for Evidence Compilation Pipeline
"""

from datetime import datetime, timezone

from ghostroute.detection.schema import AnomalyScore, DetectionResult, RuleMatch, TechniquePrediction
from ghostroute.evidence.build import build_evidence_packets
from ghostroute.reconstruction.schema import AttackPath, PathHop


def test_evidence_build_pipeline_integration(tmp_path):
    paths_file = tmp_path / "paths.jsonl"
    det_file = tmp_path / "detections.jsonl"

    # Setup path hops
    h1 = PathHop(
        event_id="evt-1",
        src_entity="A",
        dst_entity="B",
        timestamp=datetime(2026, 7, 19, 10, 0, 0, tzinfo=timezone.utc),
        event_type="logon",
        rule_match_ids=["rule-xyz"],
        anomaly_score=-0.8,
    )
    h2 = PathHop(
        event_id="evt-2",
        src_entity="B",
        dst_entity="C",
        timestamp=datetime(2026, 7, 19, 10, 5, 0, tzinfo=timezone.utc),
        event_type="process_create",
        rule_match_ids=[],
        anomaly_score=-0.9,
    )

    path_obj = AttackPath.build([h1, h2], path_score=1.5, source_type="goad")

    # Setup matching DetectionResults
    d1 = DetectionResult(
        event_id="evt-1",
        timestamp=h1.timestamp,
        src_entity="A",
        dst_entity="B",
        rule_matches=[
            RuleMatch(
                rule_id="rule-xyz",
                rule_title="Suspicious Remote Activity",
                attack_technique="T1047",
                event_id="evt-1",
            )
        ],
        anomaly_score=AnomalyScore(event_id="evt-1", raw_score=-0.8, is_anomalous=True),
        # agrees: rule matches + predictions both say T1047
        technique_prediction=TechniquePrediction(
            event_id="evt-1",
            predicted_class="T1047",
            predicted_probability=0.95,
            shap_top_features=[{"feature_name": "process_prior_count", "shap_value": 0.4}],
        ),
        is_flagged=True,
    )

    d2 = DetectionResult(
        event_id="evt-2",
        timestamp=h2.timestamp,
        src_entity="B",
        dst_entity="C",
        anomaly_score=AnomalyScore(event_id="evt-2", raw_score=-0.9, is_anomalous=True),
        # anomaly_only: no rule matches, predicts T1021.006
        technique_prediction=TechniquePrediction(
            event_id="evt-2",
            predicted_class="T1021.006",
            predicted_probability=0.88,
            shap_top_features=[{"feature_name": "fanout", "shap_value": 0.2}],
        ),
        is_flagged=True,
    )

    # Write files
    with open(paths_file, "w", encoding="utf-8") as f:
        f.write(path_obj.model_dump_json() + "\n")

    with open(det_file, "w", encoding="utf-8") as f:
        f.write(d1.to_jsonl_line() + "\n")
        f.write(d2.to_jsonl_line() + "\n")

    packets, fail_count = build_evidence_packets(paths_file, det_file)

    assert len(packets) == 1
    p = packets[0]
    assert p.path_id == path_obj.path_id
    assert len(p.hops) == 2
    assert fail_count == 0  # all matched

    # Verify hop 1 agreement status is agrees
    assert p.hops[0].ml_agreement == "agrees"
    assert p.hops[0].shap_top_features is not None
    assert p.hops[0].shap_top_features[0]["feature_name"] == "process_prior_count"

    # Verify hop 2 agreement status is anomaly_only
    assert p.hops[1].ml_agreement == "anomaly_only"
    assert p.hops[1].shap_top_features is not None
    assert p.hops[1].shap_top_features[0]["feature_name"] == "fanout"

    # Verify risk calculation
    # Raw risk score = 25.5 (anomaly) + 20.0 (agreement) + 20.0 (diversity) + 8.0 (length) = 73.5 => high
    assert p.risk_tier == "high"
    assert "both agreed on this threat behavior" in p.narrative
