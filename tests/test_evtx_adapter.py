"""
Unit tests for EvtxAdapter (JSON mode).

Tests use the local sample.evtx.json fixture. Raw .evtx binary mode
is tested separately only if python-evtx is installed (skipped otherwise).
"""

from __future__ import annotations

import json
from datetime import UTC
from pathlib import Path

from ghostroute.adapters.evtx_adapter import EvtxAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class TestEvtxJsonAdapter:
    def test_parses_fixture(self, evtx_json_file: Path):
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        # Fixture has 8 records — 7 supported EventIDs + 1 unsupported (99999)
        assert len(events) == 7

    def test_all_events_are_canonical(self, evtx_json_file: Path):
        adapter = EvtxAdapter()
        for event in adapter.parse(evtx_json_file):
            assert isinstance(event, CanonicalEvent)

    def test_source_type_is_evtx(self, evtx_json_file: Path):
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        assert all(e.source_type == "evtx" for e in events)

    def test_event_type_mapping(self, evtx_json_file: Path):
        """Verify specific EventIDs map to correct EventType values."""
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        types = {e.event_type for e in events}
        assert EventType.logon in types
        assert EventType.logon_failed in types
        assert EventType.process_create in types
        assert EventType.kerberos_auth in types
        assert EventType.network_connection in types
        assert EventType.service_install in types

    def test_logon_event_fields(self, evtx_json_file: Path):
        """4624 logon event should populate src_entity and logon_id."""
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        logon_events = [e for e in events if e.event_type == EventType.logon]
        # 4624 and 4776 → both logon
        assert len(logon_events) >= 1
        logon_4624 = logon_events[0]
        assert logon_4624.logon_id is not None

    def test_process_create_fields(self, evtx_json_file: Path):
        """4688 event should populate process_name, parent_process, command_line."""
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        proc_events = [e for e in events if e.event_type == EventType.process_create]
        assert len(proc_events) >= 1
        proc = proc_events[0]
        assert proc.process_name is not None
        assert proc.parent_process is not None
        assert proc.command_line is not None

    def test_network_connection_has_dst(self, evtx_json_file: Path):
        """Sysmon 3 network event should have a dst_entity."""
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        net_events = [e for e in events if e.event_type == EventType.network_connection]
        assert len(net_events) == 1
        assert net_events[0].dst_entity is not None

    def test_unsupported_event_id_skipped(self, evtx_json_file: Path):
        """EventID 99999 in the fixture should be counted as skipped."""
        adapter = EvtxAdapter()
        list(adapter.parse(evtx_json_file))
        assert adapter.skip_count >= 1
        assert "unsupported_event_id" in adapter.skip_reasons

    def test_timestamps_are_utc_aware(self, evtx_json_file: Path):
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        assert all(e.timestamp.tzinfo == UTC for e in events)

    def test_raw_event_id_populated(self, evtx_json_file: Path):
        adapter = EvtxAdapter()
        events = list(adapter.parse(evtx_json_file))
        assert all(e.raw_event_id is not None for e in events)


class TestEvtxJsonlFormat:
    def test_parses_jsonl_format(self, tmp_path: Path):
        """EvtxAdapter should handle JSONL (one JSON object per line) format."""
        record = {
            "EventID": "4624",
            "TimeCreated": "2024-03-15T08:00:00Z",
            "Computer": "WS01",
            "EventData": {
                "SubjectUserName": "jdoe",
                "TargetUserName": "administrator",
                "LogonId": "0x1234",
            },
        }
        jsonl_file = tmp_path / "test.jsonl"
        jsonl_file.write_text(json.dumps(record) + "\n" + json.dumps(record) + "\n")

        adapter = EvtxAdapter()
        events = list(adapter.parse(jsonl_file))
        assert len(events) == 2
        assert events[0].event_type == EventType.logon


class TestEvtxSkipHandling:
    def test_malformed_json_line_skipped(self, tmp_path: Path):
        f = tmp_path / "bad.json"
        f.write_text(
            '{"EventID": "4624", "TimeCreated": "2024-03-15T08:00:00Z"}\n{bad json line}\n'
        )

        adapter = EvtxAdapter()
        list(adapter.parse(f))
        # First line may parse (missing some fields → might error), second is bad JSON
        assert adapter.skip_count >= 1

    def test_missing_timestamp_skipped(self, tmp_path: Path):
        record = {"EventID": "4624", "EventData": {"SubjectUserName": "jdoe"}}
        f = tmp_path / "no_ts.json"
        f.write_text(json.dumps([record]))

        adapter = EvtxAdapter()
        events = list(adapter.parse(f))
        assert len(events) == 0
        assert adapter.skip_count >= 1

    def test_empty_file_yields_nothing(self, tmp_path: Path):
        f = tmp_path / "empty.json"
        f.write_text("[]")
        adapter = EvtxAdapter()
        events = list(adapter.parse(f))
        assert len(events) == 0
        assert adapter.skip_count == 0
