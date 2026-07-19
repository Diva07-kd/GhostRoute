"""
Unit tests for FeatureVector schema.

Tests verify:
  1. Valid data passes without errors.
  2. extra="forbid" is enforced (no stray fields).
  3. technique_label is passthrough (can be None or a string).
  4. JSONL round-trip preserves all fields.
  5. Numeric field bounds (hour_of_day 0–23, day_of_week 0–6, counts >= 0).
  6. FeaturizeSummary label_coverage property.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from ghostroute.features.feature_schema import FeatureVector, FeaturizeSummary


def make_fv(**overrides) -> FeatureVector:
    """Build a minimal valid FeatureVector."""
    defaults = {
        "event_id": "evt-001",
        "timestamp": datetime(2024, 3, 15, 9, 0, 0, tzinfo=UTC),
        "src_entity": "U6@DOM1",
        "dst_entity": "C625",
        "event_type": "logon",
        "technique_label": None,
        "hour_of_day": 9,
        "day_of_week": 4,
        "is_off_hours": False,
        "seconds_since_last_event_for_src_entity": None,
        "src_dst_pair_prior_count": 0,
        "src_dst_pair_is_novel": True,
        "process_prior_count_for_src_entity": None,
        "dst_entity_fanout_for_src_entity": 0,
        "event_type_prior_count_for_src_entity": 0,
    }
    defaults.update(overrides)
    return FeatureVector(**defaults)


class TestFeatureVectorConstruction:
    def test_minimal_valid(self):
        fv = make_fv()
        assert fv.event_id == "evt-001"
        assert fv.src_entity == "U6@DOM1"

    def test_all_optional_none_defaults(self):
        fv = make_fv()
        assert fv.dst_entity == "C625"  # set in make_fv
        assert fv.technique_label is None
        assert fv.seconds_since_last_event_for_src_entity is None
        assert fv.process_prior_count_for_src_entity is None

    def test_technique_label_string_accepted(self):
        fv = make_fv(technique_label="PassTheHash")
        assert fv.technique_label == "PassTheHash"

    def test_extra_field_forbidden(self):
        with pytest.raises(ValidationError):
            FeatureVector(
                event_id="x",
                timestamp=datetime(2024, 1, 1, tzinfo=UTC),
                src_entity="U1",
                event_type="logon",
                hour_of_day=8,
                day_of_week=0,
                is_off_hours=False,
                src_dst_pair_prior_count=0,
                src_dst_pair_is_novel=True,
                dst_entity_fanout_for_src_entity=0,
                event_type_prior_count_for_src_entity=0,
                unknown_injected_field="oops",  # must fail
            )

    def test_hour_of_day_bounds(self):
        with pytest.raises(ValidationError):
            make_fv(hour_of_day=24)
        with pytest.raises(ValidationError):
            make_fv(hour_of_day=-1)
        assert make_fv(hour_of_day=0).hour_of_day == 0
        assert make_fv(hour_of_day=23).hour_of_day == 23

    def test_day_of_week_bounds(self):
        with pytest.raises(ValidationError):
            make_fv(day_of_week=7)
        with pytest.raises(ValidationError):
            make_fv(day_of_week=-1)
        assert make_fv(day_of_week=0).day_of_week == 0
        assert make_fv(day_of_week=6).day_of_week == 6

    def test_counts_non_negative(self):
        with pytest.raises(ValidationError):
            make_fv(src_dst_pair_prior_count=-1)
        with pytest.raises(ValidationError):
            make_fv(dst_entity_fanout_for_src_entity=-1)
        with pytest.raises(ValidationError):
            make_fv(event_type_prior_count_for_src_entity=-1)
        with pytest.raises(ValidationError):
            make_fv(process_prior_count_for_src_entity=-1)

    def test_process_count_none_when_no_process(self):
        fv = make_fv(process_prior_count_for_src_entity=None)
        assert fv.process_prior_count_for_src_entity is None

    def test_seconds_since_none_for_first_event(self):
        fv = make_fv(seconds_since_last_event_for_src_entity=None)
        assert fv.seconds_since_last_event_for_src_entity is None

    def test_seconds_since_positive_float(self):
        fv = make_fv(seconds_since_last_event_for_src_entity=300.5)
        assert fv.seconds_since_last_event_for_src_entity == 300.5


class TestFeatureVectorJsonl:
    def test_to_jsonl_is_valid_json(self):
        fv = make_fv()
        line = fv.to_jsonl_line()
        parsed = json.loads(line)
        assert parsed["event_id"] == "evt-001"
        assert parsed["src_entity"] == "U6@DOM1"

    def test_round_trip_all_fields(self):
        fv = make_fv(
            technique_label="T1550.002",
            seconds_since_last_event_for_src_entity=120.0,
            src_dst_pair_prior_count=3,
            process_prior_count_for_src_entity=2,
            dst_entity_fanout_for_src_entity=5,
        )
        restored = FeatureVector.from_jsonl_line(fv.to_jsonl_line())
        assert restored.event_id == fv.event_id
        assert restored.technique_label == fv.technique_label
        assert restored.src_dst_pair_prior_count == fv.src_dst_pair_prior_count
        assert (
            restored.seconds_since_last_event_for_src_entity
            == fv.seconds_since_last_event_for_src_entity
        )

    def test_none_fields_serialise_as_null(self):
        fv = make_fv()
        parsed = json.loads(fv.to_jsonl_line())
        assert parsed["technique_label"] is None
        assert parsed["seconds_since_last_event_for_src_entity"] is None
        assert parsed["process_prior_count_for_src_entity"] is None


class TestFeaturizeSummary:
    def test_label_coverage_zero_total(self):
        s = FeaturizeSummary(input_path="/in", output_path="/out", total_events=0)
        assert s.label_coverage == 0.0

    def test_label_coverage_partial(self):
        s = FeaturizeSummary(
            input_path="/in",
            output_path="/out",
            total_events=100,
            labeled_events=25,
        )
        assert s.label_coverage == pytest.approx(0.25)

    def test_label_coverage_full(self):
        s = FeaturizeSummary(
            input_path="/in",
            output_path="/out",
            total_events=50,
            labeled_events=50,
        )
        assert s.label_coverage == 1.0
