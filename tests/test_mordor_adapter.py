"""
Unit tests for MordorAdapter.
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

from ghostroute.adapters.mordor_adapter import MordorAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class TestMordorAdapter:
    def test_parses_fixture(self, mordor_file: Path):
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        # Fixture has 5 events — all supported EventIDs
        assert len(events) == 5

    def test_all_events_are_canonical(self, mordor_file: Path):
        adapter = MordorAdapter()
        for event in adapter.parse(mordor_file):
            assert isinstance(event, CanonicalEvent)

    def test_source_type_is_mordor(self, mordor_file: Path):
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        assert all(e.source_type == "mordor" for e in events)

    def test_technique_labels_extracted(self, mordor_file: Path):
        """Mordor fixture embeds ATT&CK labels in metadata and tags."""
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        labeled = [e for e in events if e.technique_label is not None]
        # All 5 events in the fixture have metadata.attack_technique
        assert len(labeled) >= 4

    def test_known_technique_labels(self, mordor_file: Path):
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        labels = {e.technique_label for e in events if e.technique_label}
        assert "T1550.002" in labels
        assert "T1003.001" in labels

    def test_event_types_correct(self, mordor_file: Path):
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        types = {e.event_type for e in events}
        assert EventType.logon in types
        assert EventType.process_create in types
        assert EventType.network_connection in types
        assert EventType.logon_failed in types

    def test_sysmon_process_create(self, mordor_file: Path):
        """Sysmon EventID 1 → process_create with process_name populated."""
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        sysmon_procs = [e for e in events if e.event_type == EventType.process_create]
        assert len(sysmon_procs) >= 1
        assert any(e.process_name is not None for e in sysmon_procs)

    def test_sysmon_network_has_dst(self, mordor_file: Path):
        """Sysmon EventID 3 → network_connection with dst_entity populated."""
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        net = [e for e in events if e.event_type == EventType.network_connection]
        assert len(net) == 1
        assert net[0].dst_entity is not None

    def test_timestamps_utc_aware(self, mordor_file: Path):
        adapter = MordorAdapter()
        events = list(adapter.parse(mordor_file))
        assert all(e.timestamp.tzinfo == UTC for e in events)

    def test_no_skipped_records_on_valid_file(self, mordor_file: Path):
        adapter = MordorAdapter()
        list(adapter.parse(mordor_file))
        assert adapter.skip_count == 0


class TestMordorSkipHandling:
    def test_unsupported_event_id_skipped(self, tmp_path: Path):
        import json

        record = {
            "@timestamp": "2024-01-10T14:00:00.000Z",
            "winlog": {"event_id": 99998, "event_data": {}},
        }
        f = tmp_path / "unsupported.json"
        f.write_text(json.dumps([record]))

        adapter = MordorAdapter()
        events = list(adapter.parse(f))
        assert len(events) == 0
        assert "unsupported_event_id" in adapter.skip_reasons

    def test_missing_timestamp_skipped(self, tmp_path: Path):
        import json

        record = {"winlog": {"event_id": 4624, "event_data": {"SubjectUserName": "alice"}}}
        f = tmp_path / "no_ts.json"
        f.write_text(json.dumps([record]))

        adapter = MordorAdapter()
        events = list(adapter.parse(f))
        assert len(events) == 0
        assert adapter.skip_count == 1

    def test_jsonl_format_accepted(self, tmp_path: Path):
        import json

        record = {
            "@timestamp": "2024-01-10T14:00:00Z",
            "winlog": {
                "event_id": 4624,
                "computer_name": "HOST01",
                "event_data": {"SubjectUserName": "alice"},
            },
        }
        f = tmp_path / "events.jsonl"
        f.write_text(json.dumps(record) + "\n" + json.dumps(record) + "\n")

        adapter = MordorAdapter()
        events = list(adapter.parse(f))
        assert len(events) == 2
