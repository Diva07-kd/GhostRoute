"""
Unit tests for CanonicalEvent schema.

Tests verify:
  1. Valid data passes without errors.
  2. Naive datetimes are rejected.
  3. UTC conversion works for timezone-aware inputs.
  4. Extra top-level fields are forbidden (must go in `extra`).
  5. EventType enum rejects invalid strings.
  6. Required fields raise on missing.
  7. JSONL round-trip serialisation works.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from ghostroute.schema.canonical_event import CanonicalEvent, EventType


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def make_event(**overrides) -> CanonicalEvent:
    """Build a minimal valid CanonicalEvent, applying any overrides."""
    defaults = {
        "timestamp": datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC),
        "source_type": "lanl",
        "src_entity": "U1@C1",
        "event_type": EventType.logon,
    }
    defaults.update(overrides)
    return CanonicalEvent(**defaults)


# ---------------------------------------------------------------------------
# Valid construction
# ---------------------------------------------------------------------------
class TestValidConstruction:
    def test_minimal_valid_event(self):
        """A minimal event with only required fields should pass."""
        event = make_event()
        assert event.src_entity == "U1@C1"
        assert event.source_type == "lanl"
        assert event.event_type == EventType.logon

    def test_auto_generates_event_id(self):
        """event_id should be auto-generated if not provided."""
        e1 = make_event()
        e2 = make_event()
        assert e1.event_id != e2.event_id  # UUIDs are unique

    def test_explicit_event_id_preserved(self):
        event = make_event(event_id="my-custom-id")
        assert event.event_id == "my-custom-id"

    def test_all_optional_fields_default_none(self):
        event = make_event()
        assert event.raw_event_id is None
        assert event.dst_entity is None
        assert event.logon_id is None
        assert event.process_name is None
        assert event.parent_process is None
        assert event.command_line is None
        assert event.technique_label is None
        assert event.extra == {}

    def test_full_event_with_all_fields(self):
        event = make_event(
            raw_event_id="EVT-001",
            dst_entity="C2@HOST",
            logon_id="0x1a2b",
            process_name="cmd.exe",
            parent_process="explorer.exe",
            command_line="cmd.exe /c whoami",
            technique_label="T1550.002",
            event_type=EventType.process_create,
            extra={"custom": "value"},
        )
        assert event.technique_label == "T1550.002"
        assert event.extra == {"custom": "value"}

    def test_all_source_types_accepted(self):
        for src_type in ("evtx", "lanl", "mordor", "goad"):
            event = make_event(source_type=src_type)
            assert event.source_type == src_type

    def test_all_event_types_accepted(self):
        for et in EventType:
            event = make_event(event_type=et)
            assert event.event_type == et


# ---------------------------------------------------------------------------
# Timestamp validation
# ---------------------------------------------------------------------------
class TestTimestampValidation:
    def test_naive_datetime_rejected(self):
        """Naive datetimes must be rejected — this is the primary safety guard."""
        with pytest.raises(ValidationError) as exc_info:
            make_event(timestamp=datetime(2024, 3, 15, 8, 0, 0))  # no tzinfo
        errors = exc_info.value.errors()
        assert any(
            "timezone" in str(e).lower() or "timezone-aware" in str(e).lower() for e in errors
        )

    def test_utc_datetime_accepted(self):
        ts = datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC)
        event = make_event(timestamp=ts)
        assert event.timestamp.tzinfo is not None

    def test_non_utc_aware_converted_to_utc(self):
        """A timezone-aware datetime in a non-UTC zone should be converted to UTC."""
        # UTC+5:30 (IST)
        ist = timezone(timedelta(hours=5, minutes=30))
        ts_ist = datetime(2024, 3, 15, 13, 30, 0, tzinfo=ist)
        event = make_event(timestamp=ts_ist)
        # Should be normalised to UTC 08:00:00
        assert event.timestamp.tzinfo == UTC
        assert event.timestamp.hour == 8
        assert event.timestamp.minute == 0

    def test_timestamp_stored_as_utc(self):
        ts = datetime(2024, 6, 1, 12, 0, 0, tzinfo=UTC)
        event = make_event(timestamp=ts)
        assert event.timestamp == ts


# ---------------------------------------------------------------------------
# Extra fields
# ---------------------------------------------------------------------------
class TestExtraFields:
    def test_extra_top_level_field_forbidden(self):
        """Fields not in the schema must not silently attach to the model."""
        with pytest.raises(ValidationError):
            CanonicalEvent(
                timestamp=datetime(2024, 3, 15, tzinfo=UTC),
                source_type="lanl",
                src_entity="U1@C1",
                event_type=EventType.logon,
                unknown_field="this_should_fail",  # not in schema
            )

    def test_extra_dict_field_accepted(self):
        """Source-specific fields must go into `extra`, not top-level."""
        event = make_event(extra={"lanl_orient": "LogOn", "auth_type": "Kerberos"})
        assert event.extra["lanl_orient"] == "LogOn"
        assert event.extra["auth_type"] == "Kerberos"

    def test_empty_extra_default(self):
        event = make_event()
        assert event.extra == {}


# ---------------------------------------------------------------------------
# EventType enum
# ---------------------------------------------------------------------------
class TestEventTypeEnum:
    def test_invalid_event_type_string_rejected(self):
        with pytest.raises(ValidationError):
            make_event(event_type="invalid_type_string")  # type: ignore[arg-type]

    def test_event_type_string_coercion(self):
        """Passing a valid enum string value should work."""
        event = make_event(event_type="logon")  # type: ignore[arg-type]
        assert event.event_type == EventType.logon

    def test_all_enum_values_are_strings(self):
        """EventType inherits from str — all values should be strings."""
        for et in EventType:
            assert isinstance(et.value, str)


# ---------------------------------------------------------------------------
# Required fields
# ---------------------------------------------------------------------------
class TestRequiredFields:
    def test_missing_timestamp_raises(self):
        with pytest.raises(ValidationError):
            CanonicalEvent(
                source_type="lanl",
                src_entity="U1@C1",
                event_type=EventType.logon,
                # timestamp missing
            )

    def test_missing_source_type_raises(self):
        with pytest.raises(ValidationError):
            CanonicalEvent(
                timestamp=datetime(2024, 3, 15, tzinfo=UTC),
                src_entity="U1@C1",
                event_type=EventType.logon,
            )

    def test_missing_src_entity_raises(self):
        with pytest.raises(ValidationError):
            CanonicalEvent(
                timestamp=datetime(2024, 3, 15, tzinfo=UTC),
                source_type="lanl",
                event_type=EventType.logon,
            )


# ---------------------------------------------------------------------------
# JSONL serialisation round-trip
# ---------------------------------------------------------------------------
class TestJsonlRoundTrip:
    def test_to_jsonl_line_is_valid_json(self):
        event = make_event()
        line = event.to_jsonl_line()
        parsed = json.loads(line)
        assert parsed["src_entity"] == "U1@C1"

    def test_round_trip_preserves_all_fields(self):
        event = make_event(
            process_name="cmd.exe",
            technique_label="T1550.002",
            extra={"key": "val"},
        )
        line = event.to_jsonl_line()
        restored = CanonicalEvent.from_jsonl_line(line)
        assert restored.process_name == event.process_name
        assert restored.technique_label == event.technique_label
        assert restored.extra == event.extra
        assert restored.event_id == event.event_id

    def test_timestamp_serialised_as_iso_string(self):
        event = make_event()
        line = event.to_jsonl_line()
        parsed = json.loads(line)
        # Pydantic v2 serialises datetime as ISO string
        assert "T" in parsed["timestamp"]

    def test_from_jsonl_line_rejects_naive_timestamp(self):
        """Even when deserialising, naive timestamps should be caught."""
        bad_json = json.dumps(
            {
                "timestamp": "2024-03-15T08:00:00",  # no timezone
                "source_type": "lanl",
                "src_entity": "U1@C1",
                "event_type": "logon",
            }
        )
        with pytest.raises(ValidationError):
            CanonicalEvent.from_jsonl_line(bad_json)
