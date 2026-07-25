"""
GhostRoute — Expanded Windows Telemetry Adapter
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

# Event ID Mappings
_EVENT_ID_MAP: dict[int, EventType] = {
    4688: EventType.process_create,
    1: EventType.process_create,       # Sysmon Process Create
    4624: EventType.logon,
    4625: EventType.logon_failed,
    4634: EventType.logon,             # Logoff
    4768: EventType.kerberos_auth,     # TGT Request
    4769: EventType.kerberos_auth,     # TGS Request
    4776: EventType.logon,             # NTLM Auth
    3: EventType.network_connection,   # Sysmon Network Connect
    5156: EventType.network_connection,# Firewall Allowed Connection
    5157: EventType.network_connection,# Firewall Blocked Connection
    4697: EventType.service_install,   # Service Install (Security)
    7045: EventType.service_install,   # Service Install (System)
    12: EventType.file_access,         # Sysmon Registry Create/Delete
    13: EventType.file_access,         # Sysmon Registry Value Set
    14: EventType.file_access,         # Sysmon Registry Rename
    4657: EventType.file_access,       # Registry value modified
    4663: EventType.file_access,       # Object Access
    10: EventType.file_access,         # Sysmon Process Access
    11: EventType.file_access,         # Sysmon File Create
    4698: EventType.other,             # Scheduled Task Created
    4699: EventType.other,             # Scheduled Task Deleted
    4702: EventType.other,             # Scheduled Task Updated
    4103: EventType.other,             # PowerShell Module Logging
    4104: EventType.other,             # PowerShell Script Block Logging
    5861: EventType.other,             # WMI Subscription
    19: EventType.other,               # Sysmon WMI Event
    20: EventType.other,               # Sysmon WMI Consumer
    21: EventType.other,               # Sysmon WMI Binding
    8002: EventType.other,             # AppLocker EXE/DLL
    8005: EventType.other,             # AppLocker Script
    1116: EventType.other,             # Defender Malware Detect
    1117: EventType.other,             # Defender Malware Action
}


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


class WindowsTelemetryAdapter(BaseAdapter):
    """
    Ingests and normalizes complete Windows Security Event Logs, Sysmon, Defender,
    PowerShell, Firewall, Scheduled Tasks, AppLocker, and MDE logs into CanonicalEvent.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        log.info("windows_telemetry_parse_start", path=str(filepath))
        
        # Dispatch based on file extension
        if filepath.suffix.lower() == ".evtx":
            yield from self._parse_binary_evtx(filepath)
        else:
            yield from self._parse_jsonl(filepath)

    def _parse_binary_evtx(self, filepath: Path) -> Iterator[CanonicalEvent]:
        try:
            import Evtx.Evtx as evtx
            from ghostroute.adapters.evtx_adapter import _xml_to_dict
        except ImportError:
            log.error("python_evtx_not_installed")
            self._skip("python_evtx_not_installed")
            return

        with evtx.Evtx(str(filepath)) as log_file:
            for lineno, record in enumerate(log_file.records(), start=1):
                try:
                    xml_str = record.xml()
                    event_dict = _xml_to_dict(xml_str)
                    yield self._normalize_dict(event_dict, lineno)
                except Exception as exc:
                    self._skip(f"parse_error_record_{lineno}: {exc}")

    def _parse_jsonl(self, filepath: Path) -> Iterator[CanonicalEvent]:
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    event_dict = json.loads(line)
                    yield self._normalize_dict(event_dict, lineno)
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _normalize_dict(self, event: dict[str, Any], lineno: int) -> CanonicalEvent:
        # Resolve System fields
        system = event.get("Event", {}).get("System", event.get("System", event))
        event_data = event.get("Event", {}).get("EventData", event.get("EventData", event))
        
        raw_id_str = system.get("EventID", system.get("EventRecordID", system.get("event_id")))
        if isinstance(raw_id_str, dict):
            raw_id_str = raw_id_str.get("#text")
        raw_event_id = str(raw_id_str) if raw_id_str is not None else str(lineno)
        
        try:
            event_id_val = int(raw_event_id)
        except ValueError:
            event_id_val = 0
            
        event_type = _EVENT_ID_MAP.get(event_id_val, EventType.other)
        
        # Parse timestamp
        time_created = system.get("TimeCreated", {})
        ts_str = time_created.get("#attributes", {}).get("SystemTime", system.get("timestamp"))
        if not ts_str and isinstance(time_created, str):
            ts_str = time_created
        timestamp = _parse_timestamp(ts_str)
        
        # Entities & context
        src_entity = event_data.get("SubjectUserName", event_data.get("User", event_data.get("src_entity", "SYSTEM")))
        if isinstance(src_entity, list):
            src_entity = src_entity[0] if src_entity else "SYSTEM"
            
        dst_entity = event_data.get("TargetUserName", event_data.get("Computer", system.get("Computer", event_data.get("dst_entity"))))
        logon_id = event_data.get("TargetLogonId", event_data.get("LogonId"))
        
        # Process context
        process_name = event_data.get("NewProcessName", event_data.get("Image", event_data.get("process_name")))
        parent_process = event_data.get("ParentProcessName", event_data.get("ParentImage", event_data.get("parent_process")))
        command_line = event_data.get("CommandLine", event_data.get("command_line"))
        
        # PowerShell script block override
        if event_id_val == 4104:
            script_block = event_data.get("ScriptBlockText", event_data.get("ScriptBlock"))
            if script_block:
                command_line = script_block
                
        # Defender Malware detection overrides
        if event_id_val in [1116, 1117]:
            process_name = event_data.get("ProcessName")
            command_line = event_data.get("Path")
            
        return CanonicalEvent(
            event_id=str(system.get("EventRecordID", system.get("RecordId", lineno))),
            raw_event_id=raw_event_id,
            timestamp=timestamp,
            source_type="windows",
            src_entity=str(src_entity) if src_entity else "SYSTEM",
            dst_entity=str(dst_entity) if dst_entity else None,
            logon_id=str(logon_id) if logon_id else None,
            process_name=str(process_name) if process_name else None,
            parent_process=str(parent_process) if parent_process else None,
            command_line=str(command_line) if command_line else None,
            event_type=event_type,
            extra=event_data
        )
