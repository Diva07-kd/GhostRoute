"""
Tests for SHAP features re-join logic
"""

from pathlib import Path

from ghostroute.detection.schema import AnomalyScore, DetectionResult, TechniquePrediction
from ghostroute.evidence.shap_rejoin import load_detection_results_by_event_id, lookup_shap_features


def test_shap_rejoin_graceful_missing_and_success(tmp_path):
    # Setup temporary detections JSONL file
    det_file = tmp_path / "detections.jsonl"

    d1 = DetectionResult(
        event_id="evt-success",
        timestamp="2026-07-19T10:00:00+00:00",
        src_entity="A",
        dst_entity="B",
        anomaly_score=AnomalyScore(event_id="evt-success", raw_score=-0.8, is_anomalous=True),
        technique_prediction=TechniquePrediction(
            event_id="evt-success",
            predicted_class="T1047",
            predicted_probability=0.92,
            shap_top_features=[{"feature_name": "process_prior_count", "shap_value": 0.45}],
        ),
        is_flagged=True,
    )

    with open(det_file, "w", encoding="utf-8") as f:
        f.write(d1.to_jsonl_line() + "\n")

    indexed = load_detection_results_by_event_id(det_file)

    # 1. Verify successful lookup
    features = lookup_shap_features(indexed, "evt-success")
    assert features is not None
    assert len(features) == 1
    assert features[0]["feature_name"] == "process_prior_count"
    assert features[0]["shap_value"] == 0.45

    # 2. Verify missing key graceful lookup
    missing_features = lookup_shap_features(indexed, "evt-non-existent")
    assert missing_features is None
