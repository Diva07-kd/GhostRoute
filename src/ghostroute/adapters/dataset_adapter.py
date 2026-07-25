"""
GhostRoute — Research Dataset Adapter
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


def _parse_timestamp(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(UTC)
    try:
        dt = dateutil_parser.parse(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return datetime.now(UTC)


class DatasetAdapter(BaseAdapter):
    """
    Consolidated adapter for Mordor, OTRF, DetectionLab, GOAD v2/v3,
    Atomic Red Team, CALDERA, PurpleSharp, and HELK datasets.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        log.info("dataset_telemetry_parse_start", path=str(filepath))
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    yield from self._normalize_record(data, lineno)
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _normalize_record(self, data: dict[str, Any], lineno: int) -> Iterator[CanonicalEvent]:
        # 1. CALDERA Reports
        if "steps" in data or ("host" in data and "command" in data):
            # Caldera Agent step execution
            ts = _parse_timestamp(data.get("timestamp", data.get("created")))
            yield CanonicalEvent(
                event_id=data.get("id", f"caldera_{lineno}"),
                raw_event_id=str(lineno),
                timestamp=ts,
                source_type="caldera",
                src_entity=data.get("host", data.get("paw", "caldera_agent")),
                process_name=data.get("ability", {}).get("name", "caldera_ability"),
                command_line=data.get("command"),
                event_type=EventType.process_create,
                technique_label=data.get("ability", {}).get("technique_id"),
                extra=data
            )
            return

        # 2. Atomic Red Team Telemetry / Sim logs
        if "input_arguments" in data or "attack_technique" in data:
            ts = _parse_timestamp(data.get("time", data.get("timestamp")))
            yield CanonicalEvent(
                event_id=f"atomic_{lineno}",
                raw_event_id=str(lineno),
                timestamp=ts,
                source_type="atomic_red_team",
                src_entity="atomic_executor",
                command_line=data.get("command"),
                event_type=EventType.process_create,
                technique_label=data.get("attack_technique"),
                extra=data
            )
            return

        # 3. ECS Winlogbeat format (OTRF, DetectionLab, GOAD, HELK, Mordor)
        winlog = data.get("winlog", {})
        event_data = winlog.get("event_data", data.get("event_data", data))
        
        event_id_val = int(winlog.get("event_id", data.get("event_id", data.get("EventID", 0))))
        event_type = EventType.other
        if event_id_val in [4688, 1]:
            event_type = EventType.process_create
        elif event_id_val in [4624, 4776]:
            event_type = EventType.logon
        elif event_id_val == 4625:
            event_type = EventType.logon_failed
        elif event_id_val in [3, 5156]:
            event_type = EventType.network_connection
            
        ts_str = data.get("@timestamp", data.get("timestamp", data.get("TimeCreated", {}).get("SystemTime")))
        ts = _parse_timestamp(ts_str)
        
        src_user = event_data.get("SubjectUserName", event_data.get("User", "SYSTEM"))
        dst_host = event_data.get("TargetUserName", event_data.get("Computer", "localhost"))
        
        yield CanonicalEvent(
            event_id=data.get("id", f"dataset_{lineno}"),
            raw_event_id=str(lineno),
            timestamp=ts,
            source_type="dataset",
            src_entity=str(src_user),
            dst_entity=str(dst_host),
            process_name=event_data.get("NewProcessName", event_data.get("Image")),
            command_line=event_data.get("CommandLine"),
            event_type=event_type,
            technique_label=data.get("metadata", {}).get("attack_technique"),
            extra=data
        )
