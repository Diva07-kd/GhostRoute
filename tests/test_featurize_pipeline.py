"""
Integration tests for featurize_file() — end-to-end pipeline.

These tests run the full two-phase pipeline:
  Phase 1: ingest_file() → canonical JSONL
  Phase 2: featurize_file() → feature JSONL

Spot-checks verify specific feature values against known fixture data.
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

import pytest

from ghostroute.features.feature_schema import FeatureVector
from ghostroute.features.featurize import featurize_file
from ghostroute.pipeline.ingest import ingest_file

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def run_phase1(fixture_name: str, source_type: str, tmp_path: Path) -> Path:
    """Run ingest_file on a fixture and return the canonical JSONL path."""
    fixture = Path(__file__).parent / "fixtures" / fixture_name
    canonical = tmp_path / f"{source_type}_canonical.jsonl"
    ingest_file(fixture, source_type, canonical)
    return canonical


def read_features(path: Path) -> list[FeatureVector]:
    fvs = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                fvs.append(FeatureVector.from_jsonl_line(line))
    return fvs


# ---------------------------------------------------------------------------
# Basic pipeline sanity — all four source types
# ---------------------------------------------------------------------------


class TestFeaturizePipelineAllSources:
    @pytest.mark.parametrize(
        "fixture,source_type",
        [
            ("sample_lanl_auth.txt", "lanl"),
            ("sample_lanl_redteam.txt", "lanl"),
            ("sample.evtx.json", "evtx"),
            ("sample_mordor.json", "mordor"),
            ("sample_goad.json", "goad"),
        ],
    )
    def test_featurize_produces_output(self, fixture, source_type, tmp_path):
        canonical = run_phase1(fixture, source_type, tmp_path)
        out = tmp_path / "features.jsonl"
        summary = featurize_file(canonical, out)
        assert out.exists()
        assert summary.total_events > 0

    @pytest.mark.parametrize(
        "fixture,source_type",
        [
            ("sample_lanl_auth.txt", "lanl"),
            ("sample.evtx.json", "evtx"),
            ("sample_mordor.json", "mordor"),
            ("sample_goad.json", "goad"),
        ],
    )
    def test_all_output_lines_are_valid_feature_vectors(self, fixture, source_type, tmp_path):
        canonical = run_phase1(fixture, source_type, tmp_path)
        out = tmp_path / "features.jsonl"
        featurize_file(canonical, out)
        fvs = read_features(out)
        for fv in fvs:
            assert isinstance(fv, FeatureVector)
            assert fv.src_entity
            assert 0 <= fv.hour_of_day <= 23
            assert 0 <= fv.day_of_week <= 6
            assert fv.src_dst_pair_prior_count >= 0
            assert fv.dst_entity_fanout_for_src_entity >= 0

    @pytest.mark.parametrize(
        "fixture,source_type",
        [
            ("sample_lanl_auth.txt", "lanl"),
            ("sample.evtx.json", "evtx"),
            ("sample_mordor.json", "mordor"),
            ("sample_goad.json", "goad"),
        ],
    )
    def test_output_row_count_matches_canonical(self, fixture, source_type, tmp_path):
        canonical = run_phase1(fixture, source_type, tmp_path)
        out = tmp_path / "features.jsonl"
        summary = featurize_file(canonical, out)
        fvs = read_features(out)
        assert len(fvs) == summary.total_events

    @pytest.mark.parametrize(
        "fixture,source_type",
        [
            ("sample_lanl_auth.txt", "lanl"),
            ("sample.evtx.json", "evtx"),
            ("sample_mordor.json", "mordor"),
            ("sample_goad.json", "goad"),
        ],
    )
    def test_timestamps_preserved(self, fixture, source_type, tmp_path):
        canonical = run_phase1(fixture, source_type, tmp_path)
        out = tmp_path / "features.jsonl"
        featurize_file(canonical, out)
        fvs = read_features(out)
        for fv in fvs:
            assert fv.timestamp.tzinfo == UTC


# ---------------------------------------------------------------------------
# LANL redteam spot-checks (labeled data)
# ---------------------------------------------------------------------------


class TestLanlRedteamFeatures:
    @pytest.fixture
    def redteam_features(self, tmp_path) -> list[FeatureVector]:
        canonical = run_phase1("sample_lanl_redteam.txt", "lanl", tmp_path)
        out = tmp_path / "redteam_features.jsonl"
        featurize_file(canonical, out)
        return read_features(out)

    def test_all_events_have_technique_labels(self, redteam_features):
        """LANL redteam events all have ground-truth labels."""
        assert all(fv.technique_label is not None for fv in redteam_features)

    def test_labeled_count_in_summary(self, tmp_path):
        canonical = run_phase1("sample_lanl_redteam.txt", "lanl", tmp_path)
        out = tmp_path / "features.jsonl"
        summary = featurize_file(canonical, out)
        assert summary.labeled_events == summary.total_events
        assert summary.label_coverage == 1.0

    def test_first_event_pair_is_novel(self, redteam_features):
        """The first event in the redteam file must be novel (first occurrence)."""
        # Events are sorted by timestamp so index 0 is earliest
        fv0 = redteam_features[0]
        assert fv0.src_dst_pair_prior_count == 0
        assert fv0.src_dst_pair_is_novel is True

    def test_first_event_has_no_timing(self, redteam_features):
        """First event for any entity must have None seconds_since_last."""
        fv0 = redteam_features[0]
        assert fv0.seconds_since_last_event_for_src_entity is None

    def test_repeated_src_dst_pair_count_increments(self, redteam_features):
        """
        If the same (src, dst) pair appears multiple times, verify the 3rd
        occurrence has prior_count == 2 (not 3, not the total count).
        """
        from collections import defaultdict

        pair_events: dict = defaultdict(list)
        for fv in redteam_features:
            pair_events[(fv.src_entity, fv.dst_entity)].append(fv)

        # Find a pair that appears at least 3 times
        repeated = [(k, v) for k, v in pair_events.items() if len(v) >= 3]
        if not repeated:
            pytest.skip("No (src, dst) pair appears 3+ times in this fixture")

        _, fvs = repeated[0]
        # Events are sorted by timestamp within the output
        sorted_fvs = sorted(fvs, key=lambda x: x.timestamp)
        # 3rd occurrence (index 2) must have prior_count == 2
        assert sorted_fvs[2].src_dst_pair_prior_count == 2, (
            f"3rd occurrence of a pair has prior_count="
            f"{sorted_fvs[2].src_dst_pair_prior_count}, expected 2."
        )


# ---------------------------------------------------------------------------
# LANL auth spot-checks (unlabeled data)
# ---------------------------------------------------------------------------


class TestLanlAuthFeatures:
    @pytest.fixture
    def auth_features(self, tmp_path) -> list[FeatureVector]:
        canonical = run_phase1("sample_lanl_auth.txt", "lanl", tmp_path)
        out = tmp_path / "auth_features.jsonl"
        featurize_file(canonical, out)
        return read_features(out)

    def test_technique_labels_all_none(self, auth_features):
        """Auth events have no labels."""
        assert all(fv.technique_label is None for fv in auth_features)

    def test_label_coverage_zero(self, tmp_path):
        canonical = run_phase1("sample_lanl_auth.txt", "lanl", tmp_path)
        out = tmp_path / "features.jsonl"
        summary = featurize_file(canonical, out)
        assert summary.labeled_events == 0
        assert summary.label_coverage == 0.0

    def test_no_process_context_in_auth(self, auth_features):
        """LANL auth events have no process context → all process_prior_count None."""
        assert all(fv.process_prior_count_for_src_entity is None for fv in auth_features)

    def test_event_count_matches_fixture(self, auth_features):
        """sample_lanl_auth.txt has 20 events."""
        assert len(auth_features) == 20

    def test_fanout_monotonically_non_decreasing_per_entity(self, auth_features):
        """For each entity, fan-out must never decrease over time."""
        from collections import defaultdict

        entity_fvs: dict = defaultdict(list)
        for fv in auth_features:
            entity_fvs[fv.src_entity].append(fv)

        for entity, fvs in entity_fvs.items():
            sorted_fvs = sorted(fvs, key=lambda x: x.timestamp)
            fanouts = [fv.dst_entity_fanout_for_src_entity for fv in sorted_fvs]
            for i in range(1, len(fanouts)):
                assert fanouts[i] >= fanouts[i - 1], f"Fan-out decreased for {entity}: {fanouts}"


# ---------------------------------------------------------------------------
# Output directory creation
# ---------------------------------------------------------------------------


class TestOutputHandling:
    def test_creates_nested_output_directory(self, tmp_path):
        canonical = run_phase1("sample_lanl_auth.txt", "lanl", tmp_path)
        out = tmp_path / "nested" / "deep" / "features.jsonl"
        featurize_file(canonical, out)
        assert out.exists()

    def test_missing_input_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            featurize_file(Path("/no/such/file.jsonl"), tmp_path / "out.jsonl")


# ---------------------------------------------------------------------------
# Business-hours config propagation
# ---------------------------------------------------------------------------


class TestBusinessHoursConfig:
    def test_custom_business_hours_affects_is_off_hours(self, tmp_path):
        """Using business_start=0, business_end=24 should mark all events as in-hours."""
        canonical = run_phase1("sample_lanl_auth.txt", "lanl", tmp_path)

        out_all_business = tmp_path / "all_business.jsonl"
        featurize_file(canonical, out_all_business, business_start=0, business_end=24)
        fvs = read_features(out_all_business)
        assert all(not fv.is_off_hours for fv in fvs)

    def test_all_off_hours_when_window_zero(self, tmp_path):
        """Using business_start=0, business_end=0 should mark all events as off-hours.
        Note: window [0, 0) is empty so everything is off-hours."""
        canonical = run_phase1("sample_lanl_auth.txt", "lanl", tmp_path)
        out_all_off = tmp_path / "all_off.jsonl"
        featurize_file(canonical, out_all_off, business_start=0, business_end=0)
        fvs = read_features(out_all_off)
        assert all(fv.is_off_hours for fv in fvs)


# ---------------------------------------------------------------------------
# FeaturizeSummary properties
# ---------------------------------------------------------------------------


class TestFeaturizeSummaryProperties:
    def test_summary_timing_is_positive(self, tmp_path):
        canonical = run_phase1("sample_lanl_auth.txt", "lanl", tmp_path)
        out = tmp_path / "features.jsonl"
        summary = featurize_file(canonical, out)
        assert summary.processing_time_seconds >= 0.0
        assert summary.processing_time_seconds < 30.0

    def test_summary_paths_are_absolute(self, tmp_path):
        canonical = run_phase1("sample_lanl_auth.txt", "lanl", tmp_path)
        out = tmp_path / "features.jsonl"
        summary = featurize_file(canonical, out)
        assert Path(summary.input_path).is_absolute()
        assert Path(summary.output_path).is_absolute()

    def test_mordor_labeled_events_count(self, tmp_path):
        """Mordor fixture has labeled events (ATT&CK tags)."""
        canonical = run_phase1("sample_mordor.json", "mordor", tmp_path)
        out = tmp_path / "mordor_features.jsonl"
        summary = featurize_file(canonical, out)
        assert summary.labeled_events > 0
        assert summary.label_coverage > 0
