"""
Unit tests for GoadAdapter.
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

from ghostroute.adapters.goad_adapter import GoadAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class TestGoadAdapter:
    def test_parses_fixture(self, goad_file: Path):
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        # Fixture has 5 GOAD events — all supported EventIDs
        assert len(events) == 5

    def test_all_events_are_canonical(self, goad_file: Path):
        adapter = GoadAdapter()
        for event in adapter.parse(goad_file):
            assert isinstance(event, CanonicalEvent)

    def test_source_type_is_goad(self, goad_file: Path):
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        assert all(e.source_type == "goad" for e in events)

    def test_no_technique_labels(self, goad_file: Path):
        """GOAD lab events don't have ground-truth labels (not a labelled dataset)."""
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        assert all(e.technique_label is None for e in events)

    def test_event_type_variety(self, goad_file: Path):
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        types = {e.event_type for e in events}
        assert EventType.logon in types
        assert EventType.kerberos_auth in types
        assert EventType.process_create in types
        assert EventType.network_connection in types
        assert EventType.logon_failed in types

    def test_logon_event_has_logon_id(self, goad_file: Path):
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        logons = [e for e in events if e.event_type == EventType.logon]
        assert len(logons) >= 1
        assert logons[0].logon_id is not None

    def test_process_create_has_command_line(self, goad_file: Path):
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        procs = [e for e in events if e.event_type == EventType.process_create]
        assert len(procs) >= 1
        assert procs[0].command_line is not None

    def test_network_event_has_dst(self, goad_file: Path):
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        nets = [e for e in events if e.event_type == EventType.network_connection]
        assert len(nets) >= 1
        assert nets[0].dst_entity is not None

    def test_goad_domain_in_extra(self, goad_file: Path):
        """GOAD events should preserve domain info in extra."""
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        logons = [e for e in events if e.event_type == EventType.logon]
        assert logons[0].extra.get("channel") is not None

    def test_timestamps_utc_aware(self, goad_file: Path):
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        assert all(e.timestamp.tzinfo == UTC for e in events)

    def test_src_entity_not_equal_dst_entity(self, goad_file: Path):
        """GOAD adapter should avoid src == dst entity collisions."""
        adapter = GoadAdapter()
        events = list(adapter.parse(goad_file))
        for e in events:
            if e.dst_entity is not None:
                assert (
                    e.src_entity != e.dst_entity
                ), f"src_entity == dst_entity for {e.event_type}: {e.src_entity}"

    def test_no_skipped_on_valid_fixture(self, goad_file: Path):
        adapter = GoadAdapter()
        list(adapter.parse(goad_file))
        assert adapter.skip_count == 0


class TestGoadSkipHandling:
    def test_unsupported_event_id_skipped(self, tmp_path: Path):
        import json

        record = {
            "@timestamp": "2024-02-20T09:15:00Z",
            "winlog": {"event_id": 77777, "event_data": {}},
            "host": {"name": "DC01"},
        }
        f = tmp_path / "unsupported.json"
        f.write_text(json.dumps([record]))

        adapter = GoadAdapter()
        events = list(adapter.parse(f))
        assert len(events) == 0
        assert "unsupported_event_id" in adapter.skip_reasons

    def test_reset_stats(self, goad_file: Path):
        """Adapter stats should reset between runs."""
        adapter = GoadAdapter()
        list(adapter.parse(goad_file))
        adapter.reset_stats()
        assert adapter.skip_count == 0
        assert adapter.skip_reasons == {}
