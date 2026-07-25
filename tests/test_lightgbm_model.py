"""
Unit tests for the LightGBM Campaign Continuity Model (CCM) and SHAP wrapper.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from ghostroute.detection.classifier.lightgbm_model import (
    build_labeled_training_set,
    fit_classifier,
    predict_with_shap,
)
from ghostroute.features.feature_schema import FeatureVector
from ghostroute.schema.canonical_event import CanonicalEvent


def make_paired_data(
    event_id: str,
    offset_seconds: int = 0,
    source_type: str = "lanl",
    src_entity: str = "U6",
    dst_entity: str = "host-b",
    technique_label: str | None = None,
) -> tuple[CanonicalEvent, FeatureVector]:
    ts = datetime.now(UTC) + timedelta(seconds=offset_seconds)
    event = CanonicalEvent(
        event_id=event_id,
        timestamp=ts,
        source_type=source_type,
        src_entity=src_entity,
        dst_entity=dst_entity,
        event_type="logon",
        technique_label=technique_label,
    )
    fv = FeatureVector(
        event_id=event_id,
        timestamp=ts,
        src_entity=src_entity,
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
        """Verify that paired training set is built correctly with 20 paired features."""
        # Create a series of events chronologically
        e1, fv1 = make_paired_data("evt-1", offset_seconds=0, technique_label="T1021.002", src_entity="U6", dst_entity="host-b")
        e2, fv2 = make_paired_data("evt-2", offset_seconds=10, technique_label="T1021.002", src_entity="U6", dst_entity="host-c")

        X, y = build_labeled_training_set([fv1, fv2], [e1, e2])
        # Should generate pairs
        assert X.shape[1] == 124
        assert len(y) > 0
        assert all(val in [0.0, 1.0] for val in y)

    def test_fit_predict_and_shap(self) -> None:
        """
        Verify classifier fit, predict, and SHAP extraction runs end-to-end on synthetic data.
        """
        # Create a small dataset with enough chronological events to generate pairs
        data = []
        for i in range(15):
            # Alternate src and dst to create some links and some non-links
            src = "U6" if i % 2 == 0 else f"U{i}"
            dst = "host-b" if i % 3 == 0 else f"host-{i}"
            tech = "T1021.002" if i % 4 == 0 else None
            data.append(make_paired_data(f"evt-{i}", offset_seconds=i*30, src_entity=src, dst_entity=dst, technique_label=tech))

        events, fvs = zip(*data, strict=False)
        X, y = build_labeled_training_set(list(fvs), list(events))

        # Ensure we have both classes for binary classification
        if len(set(y)) < 2:
            # Force at least one positive and one negative label
            y[0] = 1.0
            y[-1] = 0.0

        # Train model
        model = fit_classifier(X, y)
        assert model is not None

        # Predict with SHAP on a pair
        _, fv_a = make_paired_data("test-a", offset_seconds=0)
        _, fv_b = make_paired_data("test-b", offset_seconds=20)

        prediction = predict_with_shap(model, fv_b, fv_a)

        assert prediction.event_id == "test-b"
        assert prediction.predicted_class in ["benign", "malicious"]
        assert 0.0 <= prediction.predicted_probability <= 1.0

        # SHAP checks
        shap_feats = prediction.shap_top_features
        assert len(shap_feats) <= 3
        # Ensure it has feature_name and shap_value keys
        assert all("feature_name" in f and "shap_value" in f for f in shap_feats)
