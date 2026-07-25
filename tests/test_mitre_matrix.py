"""
Unit tests for GhostRoute MitreAttackMatrix mapper.
"""

from datetime import UTC, datetime

from ghostroute.detection.mitre_matrix import MitreAttackMatrix
from ghostroute.detection.schema import AnomalyScore, DetectionResult, CampaignLinkPrediction


def test_mitre_tactic_lookup() -> None:
    matrix = MitreAttackMatrix()
    assert matrix.get_tactic_for_technique("T1059.001") == "Execution"
    assert matrix.get_tactic_for_technique("T1021.002") == "Lateral Movement"
    assert matrix.get_tactic_for_technique("T1003") == "Credential Access"
    assert matrix.get_tactic_for_technique("benign") == "Unknown"


def test_mitre_matrix_summary_report() -> None:
    matrix = MitreAttackMatrix()

    pred1 = CampaignLinkPrediction(
        event_id="m-evt-1",
        predicted_class="T1059.001",
        predicted_probability=0.88,
        shap_top_features=[],
    )
    res1 = DetectionResult(
        event_id="m-evt-1",
        timestamp=datetime.now(UTC),
        src_entity="U6",
        dst_entity=None,
        rule_matches=[],
        anomaly_score=AnomalyScore(event_id="m-evt-1", raw_score=0.8, is_anomalous=True),
        campaign_link_prediction=pred1,
        is_flagged=True,
        confidence_score=0.85,
    )

    pred2 = CampaignLinkPrediction(
        event_id="m-evt-2",
        predicted_class="T1021.002",
        predicted_probability=0.92,
        shap_top_features=[],
    )
    res2 = DetectionResult(
        event_id="m-evt-2",
        timestamp=datetime.now(UTC),
        src_entity="U6",
        dst_entity="H10",
        rule_matches=[],
        anomaly_score=AnomalyScore(event_id="m-evt-2", raw_score=0.9, is_anomalous=True),
        campaign_link_prediction=pred2,
        is_flagged=True,
        confidence_score=0.90,
    )

    report = matrix.build_matrix_summary([res1, res2])

    assert report.total_flagged_events == 2
    assert report.active_tactics_count == 2
    assert report.tactics["Execution"].event_count == 1
    assert "T1059.001" in report.tactics["Execution"].techniques_detected
    assert report.tactics["Lateral Movement"].event_count == 1
    assert "T1021.002" in report.tactics["Lateral Movement"].techniques_detected
    assert report.overall_enterprise_risk > 0.80
