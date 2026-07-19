"""
Integration tests for the pipeline ingest_file() function.

These tests run the full pipeline end-to-end on each fixture file and verify:
  - IngestSummary counts are correct
  - Output JSONL contains valid CanonicalEvent records
  - Every line in the output deserialises correctly
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ghostroute.pipeline.ingest import ADAPTER_REGISTRY, IngestSummary, ingest_file
from ghostroute.schema.canonical_event import CanonicalEvent


# ---------------------------------------------------------------------------
# Helper: read all JSONL lines and deserialise
# ---------------------------------------------------------------------------
def read_jsonl(path: Path) -> list[CanonicalEvent]:
    events = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(CanonicalEvent.from_jsonl_line(line))
    return events


# ---------------------------------------------------------------------------
# Adapter registry
# ---------------------------------------------------------------------------
class TestAdapterRegistry:
    def test_all_four_adapters_registered(self):
        assert "evtx" in ADAPTER_REGISTRY
        assert "lanl" in ADAPTER_REGISTRY
        assert "mordor" in ADAPTER_REGISTRY
        assert "goad" in ADAPTER_REGISTRY

    def test_unknown_source_type_raises(self, tmp_path: Path):
        dummy = tmp_path / "dummy.txt"
        dummy.write_text("dummy")
        with pytest.raises(ValueError, match="Unknown source_type"):
            ingest_file(dummy, "unknown_source", tmp_path / "out.jsonl")

    def test_missing_file_raises(self, tmp_path: Path):
        with pytest.raises(FileNotFoundError):
            ingest_file(Path("/nonexistent/file.txt"), "lanl", tmp_path / "out.jsonl")


# ---------------------------------------------------------------------------
# LANL integration
# ---------------------------------------------------------------------------
class TestLanlIngest:
    def test_ingest_redteam(self, lanl_redteam_file: Path, tmp_path: Path):
        out = tmp_path / "lanl_redteam.jsonl"
        summary = ingest_file(lanl_redteam_file, "lanl", out)
        assert isinstance(summary, IngestSummary)
        assert summary.records_converted == 5
        assert summary.records_skipped == 0
        assert summary.total_records == 5
        assert out.exists()

    def test_ingest_redteam_jsonl_valid(self, lanl_redteam_file: Path, tmp_path: Path):
        out = tmp_path / "lanl_redteam.jsonl"
        ingest_file(lanl_redteam_file, "lanl", out)
        events = read_jsonl(out)
        assert len(events) == 5
        for e in events:
            assert e.source_type == "lanl"
            assert e.technique_label is not None

    def test_ingest_auth(self, lanl_auth_file: Path, tmp_path: Path):
        out = tmp_path / "lanl_auth.jsonl"
        summary = ingest_file(lanl_auth_file, "lanl", out)
        assert summary.records_converted == 20
        assert summary.records_skipped == 0

    def test_ingest_summary_timing(self, lanl_redteam_file: Path, tmp_path: Path):
        out = tmp_path / "out.jsonl"
        summary = ingest_file(lanl_redteam_file, "lanl", out)
        assert summary.processing_time_seconds >= 0.0
        assert summary.processing_time_seconds < 30.0  # sanity upper bound

    def test_ingest_summary_source_type(self, lanl_redteam_file: Path, tmp_path: Path):
        out = tmp_path / "out.jsonl"
        summary = ingest_file(lanl_redteam_file, "lanl", out)
        assert summary.source_type == "lanl"

    def test_ingest_success_rate_full(self, lanl_redteam_file: Path, tmp_path: Path):
        out = tmp_path / "out.jsonl"
        summary = ingest_file(lanl_redteam_file, "lanl", out)
        assert summary.success_rate == 1.0


# ---------------------------------------------------------------------------
# EVTX integration
# ---------------------------------------------------------------------------
class TestEvtxIngest:
    def test_ingest_evtx_json(self, evtx_json_file: Path, tmp_path: Path):
        out = tmp_path / "evtx.jsonl"
        summary = ingest_file(evtx_json_file, "evtx", out)
        # 7 supported + 1 unsupported → 7 converted, 1 skipped
        assert summary.records_converted == 7
        assert summary.records_skipped == 1
        assert summary.total_records == 8

    def test_evtx_output_is_valid_jsonl(self, evtx_json_file: Path, tmp_path: Path):
        out = tmp_path / "evtx.jsonl"
        ingest_file(evtx_json_file, "evtx", out)
        events = read_jsonl(out)
        assert len(events) == 7
        assert all(e.source_type == "evtx" for e in events)

    def test_evtx_skip_reasons_populated(self, evtx_json_file: Path, tmp_path: Path):
        out = tmp_path / "evtx.jsonl"
        summary = ingest_file(evtx_json_file, "evtx", out)
        assert "unsupported_event_id" in summary.skip_reasons


# ---------------------------------------------------------------------------
# Mordor integration
# ---------------------------------------------------------------------------
class TestMordorIngest:
    def test_ingest_mordor(self, mordor_file: Path, tmp_path: Path):
        out = tmp_path / "mordor.jsonl"
        summary = ingest_file(mordor_file, "mordor", out)
        assert summary.records_converted == 5
        assert summary.records_skipped == 0

    def test_mordor_output_valid(self, mordor_file: Path, tmp_path: Path):
        out = tmp_path / "mordor.jsonl"
        ingest_file(mordor_file, "mordor", out)
        events = read_jsonl(out)
        assert all(e.source_type == "mordor" for e in events)

    def test_mordor_technique_labels_in_output(self, mordor_file: Path, tmp_path: Path):
        out = tmp_path / "mordor.jsonl"
        ingest_file(mordor_file, "mordor", out)
        events = read_jsonl(out)
        labeled = [e for e in events if e.technique_label]
        assert len(labeled) >= 4


# ---------------------------------------------------------------------------
# GOAD integration
# ---------------------------------------------------------------------------
class TestGoadIngest:
    def test_ingest_goad(self, goad_file: Path, tmp_path: Path):
        out = tmp_path / "goad.jsonl"
        summary = ingest_file(goad_file, "goad", out)
        assert summary.records_converted == 5
        assert summary.records_skipped == 0

    def test_goad_output_valid(self, goad_file: Path, tmp_path: Path):
        out = tmp_path / "goad.jsonl"
        ingest_file(goad_file, "goad", out)
        events = read_jsonl(out)
        assert all(e.source_type == "goad" for e in events)


# ---------------------------------------------------------------------------
# Output directory creation
# ---------------------------------------------------------------------------
class TestOutputDirectoryCreation:
    def test_creates_output_parent_dirs(self, lanl_redteam_file: Path, tmp_path: Path):
        """ingest_file should create nested output directories if needed."""
        out = tmp_path / "nested" / "deep" / "output.jsonl"
        ingest_file(lanl_redteam_file, "lanl", out)
        assert out.exists()


# ---------------------------------------------------------------------------
# IngestSummary model
# ---------------------------------------------------------------------------
class TestIngestSummary:
    def test_success_rate_zero_when_no_records(self):
        s = IngestSummary(
            source_type="lanl",
            input_path="/in",
            output_path="/out",
            total_records=0,
        )
        assert s.success_rate == 0.0

    def test_success_rate_calculation(self):
        s = IngestSummary(
            source_type="lanl",
            input_path="/in",
            output_path="/out",
            total_records=100,
            records_converted=90,
            records_skipped=10,
        )
        assert s.success_rate == pytest.approx(0.9)
