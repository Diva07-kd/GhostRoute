"""
GhostRoute — Mordor Dataset Adapter
======================================
Parses the Mordor project's pre-recorded security event datasets.

Mordor (https://mordordatasets.com) provides JSONL files of Windows event
logs captured during specific attacker scenarios (ATT&CK techniques).
Each file typically contains Winlogbeat-exported records.

Dataset reference:
  Rodriguez, R. & Cyb3rWard0g (2020). "The Mordor Project."
  https://github.com/OTRF/mordor
  License: Creative Commons Attribution 4.0 (CC-BY-4.0)

File formats supported
-----------------------
  1. Winlogbeat JSONL (.json / .log / .jsonl)
     One JSON object per line. Key top-level fields:
       @timestamp, winlog.event_id, winlog.event_data.*, winlog.computer_name

  2. Nested JSON array
     [ { winlogbeat_record }, ... ]

Field mapping — Winlogbeat format
------------------------------------
  @timestamp                         → timestamp
  winlog.event_id                    → raw_event_id (also used for event_type)
  winlog.computer_name               → extra["computer"]
  winlog.event_data.SubjectUserName  → src_entity   (fallback: winlog.user.name)
  winlog.event_data.TargetUserName   → dst_entity   (fallback: winlog.ev_data.DestinationHostname)
  winlog.event_data.LogonId          → logon_id
  winlog.event_data.NewProcessName   → process_name  (or winlog.event_data.Image for Sysmon)
  winlog.event_data.ParentProcessName→ parent_process
  winlog.event_data.CommandLine      → command_line
  winlog.task / winlog.opcode        → extra["task"]
  (all remaining winlog.event_data)  → extra["event_data"]

  Mordor scenario metadata (if present in outer envelope):
  metadata.attack_technique          → technique_label
"""

from __future__ import annotations

import json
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
# Reuse the same EventID map as the EVTX adapter
# ---------------------------------------------------------------------------
_EVENT_ID_MAP: dict[int, EventType] = {
    4624: EventType.logon,
    4625: EventType.logon_failed,
    4688: EventType.process_create,
    4768: EventType.kerberos_auth,
    4769: EventType.kerberos_auth,
    4776: EventType.logon,
    4697: EventType.service_install,
    1: EventType.process_create,  # Sysmon ProcessCreate
    3: EventType.network_connection,  # Sysmon NetworkConnect
    10: EventType.file_access,  # Sysmon ProcessAccess
}


def _parse_ts(raw: str) -> datetime:
    dt = dateutil_parser.parse(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _safe_get(d: Any, *keys: str, default: Any = None) -> Any:
    """Safely walk nested dict keys."""
    for key in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(key, default)
        if d is default:
            return default
    return d


class MordorAdapter(BaseAdapter):
    """
    Adapter for Mordor project JSONL/JSON security event files.

    Handles Winlogbeat-format output, which is the standard Mordor export.
    Technique labels are extracted from Mordor scenario metadata when present.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Stream CanonicalEvent objects from a Mordor JSONL or JSON file."""
        log.info("mordor_parse_start", path=str(filepath))

        with open(filepath, encoding="utf-8", errors="replace") as fh:
            content = fh.read().strip()


        if content.startswith("["):
            # JSON array format
            try:
                records = json.loads(content)
            except json.JSONDecodeError as exc:
                log.error("mordor_json_decode_failed", exc=str(exc))
                self._skip(f"json_decode_error:{exc}")
                return
            for i, record in enumerate(records):
                yield from self._process_record(record, lineno=i + 1)
        else:
            # JSONL format
            for lineno, line in enumerate(content.splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    yield from self._process_record(record, lineno=lineno)
                except json.JSONDecodeError as exc:
                    self._skip("json_decode_error")
                    log.warning("mordor_skip_line", lineno=lineno, reason=str(exc))

        log.info("mordor_parse_done", skipped=self.skip_count)

    def _process_record(self, record: dict[str, Any], lineno: int) -> Iterator[CanonicalEvent]:
        try:
            canonical = self._map_record(record)
            if canonical is not None:
                yield canonical
            else:
                self._skip("unsupported_event_id")
        except Exception as exc:
            self._skip(f"parse_error:{type(exc).__name__}")
            log.warning("mordor_skip_record", lineno=lineno, reason=str(exc))

    def _map_record(self, record: dict[str, Any]) -> CanonicalEvent | None:
        """Map a single Winlogbeat JSON record to CanonicalEvent."""

        # --------------- EventID ---------------
        event_id_raw = (
            _safe_get(record, "winlog", "event_id")
            or _safe_get(record, "event", "code")
            or record.get("EventID")
            or record.get("event_id")
        )
        try:
            event_id_int = int(str(event_id_raw).strip()) if event_id_raw else 0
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
            record.get("@timestamp")
            or record.get("timestamp")
            or record.get("TimeCreated")
            or _safe_get(record, "winlog", "time_created")
        )
        if not ts_raw:
            raise ValueError("Missing timestamp")
        timestamp = _parse_ts(str(ts_raw))

        # --------------- Winlogbeat nested fields ---------------
        winlog = record.get("winlog", {}) or {}
        event_data = winlog.get("event_data", {}) or {}
        if not event_data:
            # Fallback to root for flat EVTX JSON exports
            event_data = record
        computer = (
            winlog.get("computer_name")
            or record.get("host", {}).get("name", "")
            or record.get("Hostname")
            or record.get("Computer")
            or ""
        )

        # --------------- Entity extraction ---------------
        src_entity = (
            event_data.get("SubjectUserName")
            or _safe_get(record, "winlog", "user", "name")
            or event_data.get("User")
            or computer
            or "unknown"
        )
        dst_entity = (
            event_data.get("TargetUserName")
            or event_data.get("DestinationHostname")
            or event_data.get("DestinationIp")
            or event_data.get("WorkstationName")
            or None
        )

        logon_id = event_data.get("LogonId") or event_data.get("TargetLogonId")
        process_name = (
            event_data.get("NewProcessName")
            or event_data.get("Image")  # Sysmon
            or event_data.get("ServiceName")
        )
        parent_process = event_data.get("ParentProcessName") or event_data.get(
            "ParentImage"
        )  # Sysmon
        command_line = event_data.get("CommandLine") or event_data.get("ProcessCommandLine")

        # --------------- Technique label ---------------
        # Mordor sometimes embeds scenario metadata at the root or in a
        # "metadata" key. Extract ATT&CK technique ID if present.
        technique_label = (
            _safe_get(record, "metadata", "attack_technique")
            or _safe_get(record, "tags")  # sometimes a list; handle below
            or None
        )
        if isinstance(technique_label, list):
            # Take the first ATT&CK technique tag (T1234 pattern)
            attack_tags = [t for t in technique_label if str(t).startswith("T")]
            technique_label = attack_tags[0] if attack_tags else None

        # Flat log signature heuristic labeling for credential dump and lateral movement
        cmd_str = str(command_line).lower() if command_line else ""
        proc_str = str(process_name).lower() if process_name else ""
        svc_str = str(event_data.get("ServiceName")).lower() if event_data.get("ServiceName") else ""

        if not technique_label:
            if "psexec" in cmd_str or "psexec" in proc_str or "psexesvc" in svc_str:
                technique_label = "T1021.002"  # SMB / Windows Admin Shares
            elif "reg" in cmd_str and "save" in cmd_str and "secrets" in cmd_str:
                technique_label = "T1003.004"  # LSA Secrets Credential Dumping

        return CanonicalEvent(
            raw_event_id=str(event_id_raw),
            timestamp=timestamp,
            source_type="mordor",
            src_entity=str(src_entity),
            dst_entity=str(dst_entity) if dst_entity else None,
            logon_id=str(logon_id) if logon_id else None,
            process_name=str(process_name) if process_name else None,
            parent_process=str(parent_process) if parent_process else None,
            command_line=str(command_line) if command_line else None,
            event_type=event_type,
            technique_label=str(technique_label) if technique_label else None,
            extra={
                "event_id_int": event_id_int,
                "computer": computer,
                "event_data": event_data,
                "winlog_task": winlog.get("task"),
                "winlog_opcode": winlog.get("opcode"),
                "channel": winlog.get("channel")
                or record.get("log", {}).get("file", {}).get("path"),
            },
        )
