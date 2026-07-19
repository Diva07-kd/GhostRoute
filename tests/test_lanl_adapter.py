"""
Unit tests for LanlAdapter.

Tests use local fixture files only — no network access.
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

from ghostroute.adapters.lanl_adapter import LanlAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class TestLanlRedteamAdapter:
    def test_parses_redteam_file(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        # Fixture has 5 records — all should parse
        assert len(events) == 5

    def test_all_events_are_canonical(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        for event in adapter.parse(lanl_redteam_file):
            assert isinstance(event, CanonicalEvent)

    def test_source_type_is_lanl(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        assert all(e.source_type == "lanl" for e in events)

    def test_technique_label_populated(self, lanl_redteam_file: Path):
        """redteam.txt events must have ground-truth technique labels."""
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        assert all(e.technique_label is not None for e in events)

    def test_technique_label_values(self, lanl_redteam_file: Path):
        """First event should have PassTheHash label."""
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        labels = [e.technique_label for e in events]
        assert "PassTheHash" in labels
        assert "PassTheTicket" in labels

    def test_timestamps_are_utc_aware(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        assert all(e.timestamp.tzinfo == UTC for e in events)

    def test_src_entity_populated(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        assert all(e.src_entity for e in events)

    def test_dst_entity_populated(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        assert all(e.dst_entity is not None for e in events)

    def test_first_event_fields(self, lanl_redteam_file: Path):
        """Assert specific known values from the first fixture record."""
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        e = events[0]
        assert e.src_entity == "U6@DOM1"
        assert e.technique_label == "PassTheHash"
        assert e.event_type in (EventType.logon, EventType.kerberos_auth, EventType.other)

    def test_extra_contains_lanl_format(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_redteam_file))
        assert all(e.extra.get("lanl_format") == "redteam" for e in events)

    def test_no_skipped_records_on_valid_file(self, lanl_redteam_file: Path):
        adapter = LanlAdapter()
        list(adapter.parse(lanl_redteam_file))
        assert adapter.skip_count == 0


class TestLanlAuthAdapter:
    def test_parses_auth_file(self, lanl_auth_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_auth_file))
        assert len(events) == 20  # fixture has 20 rows

    def test_technique_label_is_none(self, lanl_auth_file: Path):
        """auth.txt has no ground-truth labels."""
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_auth_file))
        assert all(e.technique_label is None for e in events)

    def test_failed_logons_get_correct_event_type(self, lanl_auth_file: Path):
        """Rows with 'Fail' in result column must produce logon_failed events."""
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_auth_file))
        failed = [e for e in events if e.event_type == EventType.logon_failed]
        # Fixture has 3 Fail rows
        assert len(failed) == 3

    def test_extra_contains_auth_format(self, lanl_auth_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_auth_file))
        assert all(e.extra.get("lanl_format") == "auth" for e in events)

    def test_source_type(self, lanl_auth_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_auth_file))
        assert all(e.source_type == "lanl" for e in events)


class TestLanlProcAdapter:
    def test_parses_proc_file(self, lanl_proc_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_proc_file))
        assert len(events) == 10  # fixture has 10 rows

    def test_start_events_are_process_create(self, lanl_proc_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_proc_file))
        starts = [e for e in events if e.event_type == EventType.process_create]
        # Fixture has 6 "Start" rows (cmd, powershell, psexec, wmiexec, lsass, cmd)
        assert len(starts) == 6

    def test_process_name_populated(self, lanl_proc_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_proc_file))
        starts = [e for e in events if e.event_type == EventType.process_create]
        assert all(e.process_name is not None for e in starts)

    def test_known_process_names(self, lanl_proc_file: Path):
        adapter = LanlAdapter()
        events = list(adapter.parse(lanl_proc_file))
        names = {e.process_name for e in events if e.process_name}
        assert "cmd.exe" in names
        assert "psexec.exe" in names


class TestLanlSkipHandling:
    def test_skip_on_too_few_columns(self, tmp_path: Path):
        """Records with fewer than expected columns must be skipped, not crash."""
        bad_file = tmp_path / "bad_lanl_auth.txt"
        bad_file.write_text("1071160,C561$@C561\n")  # only 2 columns

        adapter = LanlAdapter()
        events = list(adapter.parse(bad_file))
        assert len(events) == 0
        assert adapter.skip_count == 1

    def test_skip_on_bad_timestamp(self, tmp_path: Path):
        """Non-integer timestamps must be skipped."""
        bad_file = tmp_path / "bad_ts.txt"
        bad_file.write_text("not_a_timestamp,U1@C1,U1@C2,C1,C2,Kerberos,Network,LogOn,Success\n")

        adapter = LanlAdapter()
        list(adapter.parse(bad_file))
        assert adapter.skip_count == 1

    def test_partial_bad_file_parses_good_records(self, tmp_path: Path):
        """Good records before/after bad ones should still be yielded."""
        mixed_file = tmp_path / "mixed_auth.txt"
        mixed_file.write_text(
            "1071160,C561$@C561,C1066@C1066,C561,C1066,Kerberos,Network,TGS,Success\n"
            "bad_line\n"
            "1071162,U31@DOM1,U31@C612,C1066,C612,Kerberos,Network,LogOn,Success\n"
        )

        adapter = LanlAdapter()
        events = list(adapter.parse(mixed_file))
        assert len(events) == 2
        assert adapter.skip_count == 1
