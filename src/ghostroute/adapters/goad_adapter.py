"""
GhostRoute — GOAD (Game of Active Directory) Adapter
======================================================
Parses log exports from the GOAD (Game of Active Directory) lab environment.

GOAD (https://github.com/Orange-Cyberdefense/GOAD) is a pentest Active
Directory lab with pre-configured vulnerable Windows domains. It typically
ships with a Winlogbeat → Logstash → Elasticsearch pipeline, and this
adapter targets the Winlogbeat JSON export format from that stack.

Assumed log export format
--------------------------
GOAD's standard setup uses Winlogbeat with the following configuration:
  - Output: Logstash or Elasticsearch
  - Index naming: winlogbeat-*
  - Each document follows the Winlogbeat ECS (Elastic Common Schema) format

The JSON shape (one object per line in JSONL, or array export) is:
  {
    "@timestamp": "2024-01-15T14:23:01.123Z",
    "winlog": {
      "event_id": 4624,
      "computer_name": "DC01.sevenkingdoms.local",
      "channel": "Security",
      "event_data": {
        "SubjectUserName": "NORTHOF$",
        "TargetUserName": "jon.snow",
        "LogonType": "3",
        "WorkstationName": "WINTERFELL",
        "LogonId": "0x5e4f3"
      },
      "user": { "name": "jon.snow", "domain": "SEVENKINGDOMS" }
    },
    "host": { "name": "DC01.sevenkingdoms.local", "ip": ["10.10.10.10"] },
    "log": { "level": "information" },
    "event": { "code": "4624", "category": ["authentication"] },
    "tags": ["goad", "sevenkingdoms"]
  }

NOTE: If your specific GOAD deployment exports logs in a different shape
(e.g., raw XML, different key paths, or through a custom Logstash pipeline),
update the field paths in `_map_record()` and document the change here.

Field mapping
-------------
  @timestamp                          → timestamp
  winlog.event_id / event.code        → raw_event_id (→ event_type)
  winlog.computer_name / host.name    → extra["computer"]
  winlog.event_data.SubjectUserName   → src_entity
  winlog.user.name                    → src_entity (fallback)
  winlog.event_data.TargetUserName    → dst_entity
  winlog.event_data.WorkstationName   → dst_entity (fallback)
  winlog.event_data.LogonId           → logon_id
  winlog.event_data.NewProcessName    → process_name
  winlog.event_data.Image             → process_name (Sysmon)
  winlog.event_data.ParentProcessName → parent_process
  winlog.event_data.CommandLine       → command_line
  host.ip[0]                          → extra["src_ip"]
  winlog.channel                      → extra["channel"]
  tags                                → extra["tags"]

Dataset reference:
  Orange-Cyberdefense (2023). "GOAD — Game of Active Directory"
  https://github.com/Orange-Cyberdefense/GOAD
  License: MIT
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
# EventID → EventType (same set as EVTX/Mordor)
# ---------------------------------------------------------------------------
_EVENT_ID_MAP: dict[int, EventType] = {
    4624: EventType.logon,
    4625: EventType.logon_failed,
    4688: EventType.process_create,
    4768: EventType.kerberos_auth,
    4769: EventType.kerberos_auth,
    4776: EventType.logon,
    4697: EventType.service_install,
    1: EventType.process_create,
    3: EventType.network_connection,
    10: EventType.file_access,
}


def _parse_ts(raw: str) -> datetime:
    dt = dateutil_parser.parse(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _safe_get(d: Any, *keys: str, default: Any = None) -> Any:
    for key in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(key, default)
        if d is default:
            return default
    return d


class GoadAdapter(BaseAdapter):
    """
    Adapter for GOAD (Game of Active Directory) lab log exports.

    GOAD uses Winlogbeat ECS-format JSON, making this adapter very similar
    to MordorAdapter but with GOAD-specific field paths and lab metadata.

    If you change your GOAD Winlogbeat output configuration, update the
    field mapping comment block at the top of this file.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Stream CanonicalEvent objects from a GOAD JSON/JSONL export."""
        log.info("goad_parse_start", path=str(filepath))

        with open(filepath, encoding="utf-8", errors="replace") as fh:
            content = fh.read().strip()


        if content.startswith("["):
            try:
                records = json.loads(content)
            except json.JSONDecodeError as exc:
                log.error("goad_json_decode_failed", exc=str(exc))
                self._skip(f"json_decode_error:{exc}")
                return
            for i, record in enumerate(records):
                yield from self._process_record(record, lineno=i + 1)
        else:
            for lineno, line in enumerate(content.splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    yield from self._process_record(record, lineno=lineno)
                except json.JSONDecodeError as exc:
                    self._skip("json_decode_error")
                    log.warning("goad_skip_line", lineno=lineno, reason=str(exc))

        log.info("goad_parse_done", skipped=self.skip_count)

    def _process_record(self, record: dict[str, Any], lineno: int) -> Iterator[CanonicalEvent]:
        try:
            canonical = self._map_record(record)
            if canonical is not None:
                yield canonical
            else:
                self._skip("unsupported_event_id")
        except Exception as exc:
            self._skip(f"parse_error:{type(exc).__name__}")
            log.debug("goad_skip_record", lineno=lineno, reason=str(exc))

    def _map_record(self, record: dict[str, Any]) -> CanonicalEvent | None:
        """Map a single GOAD/Winlogbeat JSON record to CanonicalEvent."""

        # --------------- EventID ---------------
        event_id_raw = (
            _safe_get(record, "winlog", "event_id")
            or _safe_get(record, "event", "code")
            or record.get("EventID")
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
        ts_raw = record.get("@timestamp") or record.get("timestamp")
        if not ts_raw:
            raise ValueError("Missing @timestamp")
        timestamp = _parse_ts(str(ts_raw))

        # --------------- Nested structures ---------------
        winlog = record.get("winlog", {}) or {}
        event_data = winlog.get("event_data", {}) or {}
        host = record.get("host", {}) or {}

        computer = winlog.get("computer_name") or host.get("name") or ""
        src_ip_list = host.get("ip", [])
        src_ip = src_ip_list[0] if src_ip_list else None

        # --------------- Entity extraction ---------------
        # GOAD-specific: prefer winlog.user.name for src_entity (the logged-on principal)
        src_entity = (
            event_data.get("SubjectUserName")
            or _safe_get(record, "winlog", "user", "name")
            or event_data.get("TargetUserName")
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

        # Avoid src == dst when target and subject are the same user
        if dst_entity and dst_entity == src_entity:
            dst_entity = computer or None

        logon_id = event_data.get("LogonId") or event_data.get("TargetLogonId")
        process_name = (
            event_data.get("NewProcessName")
            or event_data.get("Image")  # Sysmon
            or event_data.get("ServiceName")
        )
        parent_process = event_data.get("ParentProcessName") or event_data.get(
            "ParentImage"
        )  # Sysmon
        command_line = event_data.get("CommandLine")

        # GOAD logs have no ground-truth technique labels (it's a lab, not labelled dataset)
        technique_label: str | None = None

        tags = record.get("tags", [])

        return CanonicalEvent(
            raw_event_id=str(event_id_raw),
            timestamp=timestamp,
            source_type="goad",
            src_entity=str(src_entity),
            dst_entity=str(dst_entity) if dst_entity else None,
            logon_id=str(logon_id) if logon_id else None,
            process_name=str(process_name) if process_name else None,
            parent_process=str(parent_process) if parent_process else None,
            command_line=str(command_line) if command_line else None,
            event_type=event_type,
            technique_label=technique_label,
            extra={
                "event_id_int": event_id_int,
                "computer": computer,
                "src_ip": src_ip,
                "channel": winlog.get("channel"),
                "event_data": event_data,
                "tags": tags,
                "domain": _safe_get(record, "winlog", "user", "domain"),
            },
        )
