"""
GhostRoute — Windows EVTX Adapter
====================================
Handles two input modes:

  Mode A — Raw .evtx binary files
    Parsed via the `python-evtx` library (Evtx package).
    Each EventRecord XML is parsed and key fields extracted.

  Mode B — EVTX JSON export
    Many tools (Chainsaw, EvtxECmd, Get-WinEvent | ConvertTo-Json)
    export EVTX records as JSON/JSONL. This adapter handles:
      - A JSON array of event objects: [{ ... }, { ... }]
      - Newline-delimited JSON (JSONL): one object per line

Auto-detection: if the file extension is .evtx → Mode A; otherwise → Mode B.

Supported Windows EventIDs
---------------------------
  4624  — Logon (successful)             → EventType.logon
  4625  — Logon failure                  → EventType.logon_failed
  4688  — Process creation               → EventType.process_create
  4768  — Kerberos TGT request           → EventType.kerberos_auth
  4769  — Kerberos TGS request           → EventType.kerberos_auth
  4776  — NTLM authentication            → EventType.logon
  4697  — Service installation           → EventType.service_install
  Sysmon 1 — ProcessCreate               → EventType.process_create
  Sysmon 3 — NetworkConnect              → EventType.network_connection
  Sysmon 10 — ProcessAccess (LSASS)      → EventType.file_access

Field mapping — JSON export format
-------------------------------------
  Event.System.TimeCreated['#attributes']['SystemTime'] → timestamp
  Event.System.EventID                                  → raw_event_id
  Event.System.Computer                                 → extra["computer"]
  Event.EventData.SubjectUserName / TargetUserName      → src_entity
  Event.EventData.WorkstationName / IpAddress           → dst_entity
  Event.EventData.LogonId                               → logon_id
  Event.EventData.NewProcessName                        → process_name
  Event.EventData.ParentProcessName                     → parent_process
  Event.EventData.CommandLine                           → command_line
  (all EventData fields)                                → extra["event_data"]

Field mapping — raw EVTX
--------------------------
  Record TimeGenerated                                   → timestamp
  System/EventID                                         → raw_event_id
  System/Computer                                        → extra["computer"]
  EventData fields (varies per EventID)                  → same as JSON above
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog
from dateutil import parser as dateutil_parser

from ghostroute.adapters.base import BaseAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# EventID → EventType mapping
# ---------------------------------------------------------------------------
_EVENT_ID_MAP: dict[int, EventType] = {
    4624: EventType.logon,
    4625: EventType.logon_failed,
    4634: EventType.logon,
    4648: EventType.logon,
    4672: EventType.other,
    4688: EventType.process_create,
    4697: EventType.service_install,
    4698: EventType.process_create,
    4720: EventType.other,
    4722: EventType.other,
    4728: EventType.other,
    4732: EventType.other,
    4765: EventType.other,  # SID History Added
    4768: EventType.kerberos_auth,
    4769: EventType.kerberos_auth,
    4776: EventType.logon,
    5140: EventType.network_connection,
    5145: EventType.network_connection,
    # Sysmon event IDs
    1: EventType.process_create,
    3: EventType.network_connection,
    10: EventType.file_access,
    11: EventType.file_access,
    # PowerShell Event IDs
    4103: EventType.other,
    4104: EventType.other,
}


_SUPPORTED_EVENT_IDS = set(_EVENT_ID_MAP.keys())


def _parse_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 or Windows FILETIME string to UTC-aware datetime."""
    try:
        dt = dateutil_parser.parse(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return datetime.now(UTC)


class EvtxAdapter(BaseAdapter):
    """
    Adapter for Windows EVTX files and EVTX JSON exports.

    Parses raw .evtx binary (via python-evtx) or JSON/JSONL exports
    from tools like Chainsaw or EvtxECmd.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Dispatch to raw EVTX or JSON parser based on file extension."""
        if filepath.suffix.lower() == ".evtx":
            yield from self._parse_raw_evtx(filepath)
        else:
            yield from self._parse_json(filepath)

    # ------------------------------------------------------------------
    # Raw .evtx parser (via python-evtx)
    # ------------------------------------------------------------------
    def _parse_raw_evtx(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Parse a binary .evtx file using the python-evtx library."""
        try:
            import Evtx.Evtx as evtx
        except ImportError:
            log.error("python_evtx_not_installed", hint="pip install python-evtx")
            self._skip("python_evtx_not_installed")
            return

        log.info("evtx_raw_parse_start", path=str(filepath))

        with evtx.Evtx(str(filepath)) as log_file:
            for record in log_file.records():
                try:
                    xml_str = record.xml()
                    event_dict = _xml_to_dict(xml_str)
                    canonical = _dict_to_canonical(
                        event_dict, raw_event_id=str(record.record_num())
                    )
                    if canonical is not None:
                        yield canonical
                    else:
                        self._skip("unsupported_event_id")
                except Exception as exc:
                    self._skip(f"parse_error:{type(exc).__name__}")
                    log.warning("evtx_skip_record", reason=str(exc))

        log.info("evtx_raw_parse_done", skipped=self.skip_count)

    # ------------------------------------------------------------------
    # JSON / JSONL parser
    # ------------------------------------------------------------------
    def _parse_json(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """
        Parse EVTX records exported as JSON (array) or JSONL (one per line).

        Supports both:
          - Array format: [ {event}, {event}, ... ]
          - JSONL format: {event}\\n{event}\\n...
        """
        log.info("evtx_json_parse_start", path=str(filepath))

        with open(filepath, encoding="utf-8", errors="replace") as fh:
            content = fh.read().strip()


        if content.startswith("["):
            # Array format
            try:
                records = json.loads(content)
            except json.JSONDecodeError as exc:
                log.error("evtx_json_decode_failed", exc=str(exc))
                self._skip(f"json_decode_error:{exc}")
                return
            for i, record in enumerate(records):
                yield from self._yield_from_record(record, lineno=i + 1)
        else:
            # JSONL format — line by line
            for lineno, line in enumerate(content.splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    yield from self._yield_from_record(record, lineno=lineno)
                except json.JSONDecodeError as exc:
                    self._skip("json_decode_error")
                    log.warning("evtx_skip_line", lineno=lineno, reason=str(exc))

        log.info("evtx_json_parse_done", skipped=self.skip_count)

    def _yield_from_record(self, record: dict[str, Any], lineno: int) -> Iterator[CanonicalEvent]:
        """Convert a single JSON event dict to a CanonicalEvent, if supported."""
        try:
            canonical = _dict_to_canonical(record)
            if canonical is not None:
                yield canonical
            else:
                self._skip("unsupported_event_id")
        except Exception as exc:
            self._skip(f"parse_error:{type(exc).__name__}")
            log.warning("evtx_skip_record", lineno=lineno, reason=str(exc))


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _xml_to_dict(xml_str: str) -> dict[str, Any]:
    """
    Convert an EVTX record's XML string into a nested dict.
    Produces the same shape as a JSON-exported event for unified processing.
    Robust against missing or custom XML namespaces, UserData, and raw Data nodes.
    """
    try:
        root = ET.fromstring(xml_str)
    except Exception:
        return {}

    def local_tag(el: ET.Element) -> str:
        return el.tag.split("}")[-1] if "}" in el.tag else el.tag

    system_el = None
    event_data_el = None
    user_data_el = None

    for child in root:
        tag = local_tag(child)
        if tag == "System":
            system_el = child
        elif tag == "EventData":
            event_data_el = child
        elif tag == "UserData":
            user_data_el = child

    event_id_val = ""
    time_created_val = ""
    computer_val = ""

    if system_el is not None:
        for s_child in system_el:
            stag = local_tag(s_child)
            if stag == "EventID":
                event_id_val = s_child.text or ""
            elif stag == "TimeCreated":
                time_created_val = s_child.get("SystemTime") or s_child.text or ""
            elif stag == "Computer":
                computer_val = s_child.text or ""

    event_data: dict[str, Any] = {}

    if event_data_el is not None:
        for idx, d_child in enumerate(event_data_el):
            name = d_child.get("Name") or f"Data_{idx}"
            event_data[name] = d_child.text or ""
    elif user_data_el is not None:
        for ud_child in user_data_el:
            for sub in ud_child:
                event_data[local_tag(sub)] = sub.text or ""

    return {
        "EventID": event_id_val,
        "TimeCreated": time_created_val,
        "Computer": computer_val,
        "EventData": event_data,
    }


def _dict_to_canonical(
    record: dict[str, Any], raw_event_id: str | None = None
) -> CanonicalEvent | None:
    """
    Map a normalised event dict (from JSON export or XML parse) to CanonicalEvent.

    Returns None if the event ID is not in the supported set, so the caller
    can count it as an unsupported-but-not-malformed skip.
    """
    # --------------- Locate EventID ---------------
    # JSON exports may nest it differently depending on the tool.
    # We handle the most common shapes.
    event_id_raw = (
        record.get("EventID")
        or record.get("event_id")
        or _nested_get(record, "Event", "System", "EventID")
        or _nested_get(record, "winlog", "event_id")
        or ""
    )
    try:
        event_id_int = int(str(event_id_raw).split("#")[0].strip()) if event_id_raw else 0
    except (ValueError, TypeError):
        event_id_int = 0

    if event_id_int in _EVENT_ID_MAP:
        event_type = _EVENT_ID_MAP[event_id_int]
    elif 1 <= event_id_int <= 9999:
        event_type = EventType.other
    else:
        return None

    # --------------- Timestamp ---------------
    ts_raw = (
        record.get("TimeCreated")
        or record.get("@timestamp")
        or _nested_get(record, "Event", "System", "TimeCreated", "@SystemTime")
        or _nested_get(record, "winlog", "time_created")
        or ""
    )
    if not ts_raw:
        return None
    try:
        timestamp = _parse_timestamp(str(ts_raw))
    except Exception:
        return None

    # --------------- EventData ---------------
    event_data: dict[str, Any] = (
        record.get("EventData")
        or _nested_get(record, "Event", "EventData")
        or _nested_get(record, "winlog", "event_data")
        or {}
    )
    if isinstance(event_data, str):
        event_data = {}

    # --------------- Entity extraction (per EventID) ---------------
    src_entity = (
        event_data.get("SubjectUserName")
        or event_data.get("SourceUserName")
        or event_data.get("User")
        or record.get("Computer", "unknown")
    )
    dst_entity = (
        event_data.get("TargetUserName")
        or event_data.get("DestinationHostname")
        or event_data.get("DestinationIp")
        or event_data.get("WorkstationName")
        or None
    )

    logon_id = event_data.get("LogonId") or event_data.get("TargetLogonId") or None
    process_name = (
        event_data.get("NewProcessName")
        or event_data.get("Image")  # Sysmon field
        or event_data.get("ServiceName")
        or ("powershell.exe" if event_id_int in [4103, 4104] else None)
    )
    parent_process = (
        event_data.get("ParentProcessName") or event_data.get("ParentImage") or None  # Sysmon field
    )
    command_line = (
        event_data.get("CommandLine")
        or event_data.get("ProcessCommandLine")
        or event_data.get("ScriptBlockText")
        or event_data.get("ContextInfo")
        or event_data.get("Payload")
        or None
    )


    computer = record.get("Computer") or _nested_get(record, "Event", "System", "Computer") or ""

    return CanonicalEvent(
        raw_event_id=raw_event_id or str(event_id_raw),
        timestamp=timestamp,
        source_type="evtx",
        src_entity=src_entity or computer or "unknown",
        dst_entity=dst_entity or None,
        logon_id=str(logon_id) if logon_id else None,
        process_name=str(process_name) if process_name else None,
        parent_process=str(parent_process) if parent_process else None,
        command_line=str(command_line) if command_line else None,
        event_type=event_type,
        extra={
            "event_id_int": event_id_int,
            "computer": computer,
            "event_data": event_data,
        },
    )


def _nested_get(d: Any, *keys: str) -> Any:
    """Safely traverse nested dicts."""
    for key in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(key)
    return d
