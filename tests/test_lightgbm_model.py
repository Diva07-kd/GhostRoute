"""
Unit tests for the LightGBM classifier and SHAP wrapper.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from ghostroute.detection.classifier.lightgbm_model import (
    build_labeled_training_set,
    fit_classifier,
    predict_with_shap,
)
from ghostroute.features.feature_schema import FeatureVector
from ghostroute.schema.canonical_event import CanonicalEvent


def make_paired_data(
    event_id: str,
    source_type: str = "lanl",
    label: str | None = None,
) -> tuple[CanonicalEvent, FeatureVector]:
    ts = datetime.now(UTC)
    event = CanonicalEvent(
        event_id=event_id,
        timestamp=ts,
        source_type=source_type,
        src_entity="U6",
        event_type="logon",
        technique_label=label,
    )
    fv = FeatureVector(
        event_id=event_id,
        timestamp=ts,
        src_entity="U6",
        event_type="logon",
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


class TestLightGBMModel:
    def test_build_labeled_training_set_mapping(self) -> None:
        """Verify that None/null labels map to 'benign' and GOAD data raises ValueError."""
        e1, fv1 = make_paired_data("evt-1", label="T1021.002")
        e2, fv2 = make_paired_data("evt-2", label=None)  # should map to 'benign'

        X, y = build_labeled_training_set([fv1, fv2], [e1, e2])
        assert X.shape == (2, 8)
        assert y[0] == "T1021.002"
        assert y[1] == "benign"

        # GOAD Check
        e3, fv3 = make_paired_data("evt-3", source_type="goad")
        with pytest.raises(ValueError, match="GOAD must be excluded"):
            build_labeled_training_set([fv3], [e3])

    def test_fit_predict_and_shap(self) -> None:
        """
        Verify classifier fit, predict, and SHAP extraction runs end-to-end on synthetic data.
        """
        # Create a small dataset with benign and a single technique class
        # (Need enough samples for multiclass training)
        data = []
        for i in range(15):
            data.append(make_paired_data(f"b-{i}", label=None))
        for i in range(10):
            data.append(make_paired_data(event_id=f"t-{i}", label="T1021.002"))

        events, fvs = zip(*data, strict=False)
        X, y = build_labeled_training_set(list(fvs), list(events))

        # Train model
        model = fit_classifier(X, y)
        assert model is not None

        # Predict with SHAP on a single sample
        test_fv = make_paired_data("test-pred", label=None)[1]
        prediction = predict_with_shap(model, test_fv)

        assert prediction.event_id == "test-pred"
        assert prediction.predicted_class in ["benign", "T1021.002"]
        assert 0.0 <= prediction.predicted_probability <= 1.0

        # SHAP checks
        shap_feats = prediction.shap_top_features
        # Maximum of 3 top features returned
        assert len(shap_feats) == 3
        # Ensure it has feature_name and shap_value keys
        assert all("feature_name" in f and "shap_value" in f for f in shap_feats)
        # Ensure sorted descending by absolute SHAP value contribution
        abs_shaps = [abs(f["shap_value"]) for f in shap_feats]
        assert abs_shaps == sorted(abs_shaps, reverse=True)
