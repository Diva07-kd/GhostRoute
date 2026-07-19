"""
Integration tests for DetectionEngine orchestration.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import lightgbm as lgb
import numpy as np
import yaml
from sklearn.ensemble import IsolationForest

from ghostroute.detection.engine import DetectionEngine
from ghostroute.detection.rules.rule_engine import RuleEngine
from ghostroute.features.feature_schema import FeatureVector
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def make_event_fv(
    event_id: str,
    process_name: str | None = None,
    source_type: str = "lanl",
) -> tuple[CanonicalEvent, FeatureVector]:
    ts = datetime.now(UTC)
    event = CanonicalEvent(
        event_id=event_id,
        timestamp=ts,
        source_type=source_type,
        src_entity="U6",
        event_type=EventType.process_create,
        process_name=process_name,
    )
    fv = FeatureVector(
        event_id=event_id,
        timestamp=ts,
        src_entity="U6",
        event_type="process_create",
        hour_of_day=9,
        day_of_week=4,
        is_off_hours=False,
        seconds_since_last_event_for_src_entity=10.0,
        src_dst_pair_prior_count=1,
        src_dst_pair_is_novel=False,
        process_prior_count_for_src_entity=2,
        dst_entity_fanout_for_src_entity=1,
        event_type_prior_count_for_src_entity=1,
    )
    return event, fv


class TestDetectionEngine:
    def test_conditional_classifier_invocation(self, tmp_path: Path) -> None:
        """
        Verify that the classifier is invoked only when an event is flagged
        by rule matches or anomaly detection.
        """
        # 1. Setup Rule Engine with a dummy rule matching process_name: 'psexec.exe'
        rule_dir = tmp_path / "rules"
        rule_dir.mkdir()
        rule_content = {
            "title": "PsExec Match",
            "id": "rule-psexec",
            "detection": {
                "selection": {"process_name": "psexec.exe"},
                "condition": "selection",
            },
        }
        with open(rule_dir / "psexec.yml", "w", encoding="utf-8") as f:
            yaml.dump(rule_content, f)

        rule_engine = RuleEngine()
        rule_engine.load_rules(rule_dir)

        # 2. Setup Isolation Forest Mock
        # We need mock fitted models that we can query
        if_model_lanl = MagicMock(spec=IsolationForest)
        # Mock score_samples to return 0.0 or -0.5
        if_model_lanl.score_samples.return_value = [-0.1]
        # offset_ represents the anomaly threshold (default from fit)
        if_model_lanl.offset_ = -0.2

        if_models = {"lanl": if_model_lanl}

        # 3. Setup LightGBM Mock
        # We mock LGBMClassifier predict and predict_proba for the SHAP wrapper
        lgb_model = MagicMock(spec=lgb.LGBMClassifier)
        lgb_model.predict.return_value = ["benign"]
        lgb_model.predict_proba.return_value = [[0.95, 0.05]]
        lgb_model.classes_ = np.array(["benign", "T1021.002"])

        # We must also mock the shap explainer output so predict_with_shap works
        # shap.TreeExplainer internally inspects model structure, so we mock predict_with_shap
        # directly in this integration test to verify the orchestrator's conditional logic.
        engine = DetectionEngine(rule_engine, if_models, lgb_model)

        # Let's mock predict_with_shap in the engine module context
        from ghostroute.detection.schema import TechniquePrediction

        dummy_pred = TechniquePrediction(
            event_id="test-evt",
            predicted_class="benign",
            predicted_probability=0.95,
            shap_top_features=[],
        )
        import ghostroute.detection.engine as det_engine_mod

        det_engine_mod.predict_with_shap = MagicMock(return_value=dummy_pred)

        # ----------------------------------------------------
        # Case A: Event is CLEAN (not anomalous, no rule match)
        # ----------------------------------------------------
        # Normal process, score_samples is -0.1 which is >= offset_ (-0.2) -> inlier
        ev_clean, fv_clean = make_event_fv("clean-evt", process_name="clean.exe")
        if_model_lanl.score_samples.return_value = [-0.1]

        results_clean = list(engine.run([ev_clean], [fv_clean]))
        assert len(results_clean) == 1
        res_clean = results_clean[0]

        assert res_clean.is_flagged is False
        assert len(res_clean.rule_matches) == 0
        assert res_clean.anomaly_score.is_anomalous is False
        # Classifier MUST NOT be invoked
        assert res_clean.technique_prediction is None
        assert det_engine_mod.predict_with_shap.call_count == 0

        # ----------------------------------------------------
        # Case B: Event matches RULE (flagged)
        # ----------------------------------------------------
        ev_rule, fv_rule = make_event_fv("rule-evt", process_name="psexec.exe")
        if_model_lanl.score_samples.return_value = [-0.1]  # normal score

        results_rule = list(engine.run([ev_rule], [fv_rule]))
        assert len(results_rule) == 1
        res_rule = results_rule[0]

        assert res_rule.is_flagged is True
        assert len(res_rule.rule_matches) == 1
        # Classifier MUST be invoked
        assert res_rule.technique_prediction is not None
        assert det_engine_mod.predict_with_shap.call_count == 1
        det_engine_mod.predict_with_shap.reset_mock()

        # ----------------------------------------------------
        # Case C: Event is ANOMALOUS (flagged)
        # ----------------------------------------------------
        # Normal process, but score_samples is -0.3 which is < offset_ (-0.2) -> anomalous
        ev_anom, fv_anom = make_event_fv("anom-evt", process_name="clean.exe")
        if_model_lanl.score_samples.return_value = [-0.3]

        results_anom = list(engine.run([ev_anom], [fv_anom]))
        assert len(results_anom) == 1
        res_anom = results_anom[0]

        assert res_anom.is_flagged is True
        assert res_anom.anomaly_score.is_anomalous is True
        # Classifier MUST be invoked
        assert res_anom.technique_prediction is not None
        assert det_engine_mod.predict_with_shap.call_count == 1
