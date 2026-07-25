"""
GhostRoute — Linux Telemetry Adapter
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
import structlog
from dateutil import parser as dateutil_parser

from ghostroute.adapters.base import BaseAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

log = structlog.get_logger(__name__)

# Regex for key-value extraction in Auditd logs
_AUDITD_KV = re.compile(r'(\w+)=(?:"([^"]*)"|([^\s]*))')


def _parse_auditd_line(line: str) -> dict[str, str]:
    res = {}
    for match in _AUDITD_KV.finditer(line):
        val = match.group(2) if match.group(2) is not None else match.group(3)
        res[match.group(1)] = val
    return res


def _parse_timestamp(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(UTC)
    try:
        # Check if Unix timestamp with milliseconds
        if raw.startswith("audit(") or "." in raw:
            match = re.search(r'([\d.]+)', raw)
            if match:
                return datetime.fromtimestamp(float(match.group(1)), UTC)
        dt = dateutil_parser.parse(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return datetime.now(UTC)


class LinuxTelemetryAdapter(BaseAdapter):
    """
    Adapter for Linux Auditd, Syslog, Journald, OSQuery, SSH, sudo, and cron logs.
    Normalizes them to CanonicalEvent.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        log.info("linux_telemetry_parse_start", path=str(filepath))
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    yield self._normalize_line(line, lineno)
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _normalize_line(self, line: str, lineno: int) -> CanonicalEvent:
        # 1. OSQuery JSON / Journald JSON detection
        if line.startswith("{"):
            data = json.loads(line)
            return self._normalize_json(data, lineno)

        # 2. Auditd raw logs detection
        if "type=" in line and "msg=" in line:
            kv = _parse_auditd_line(line)
            return self._normalize_auditd(kv, lineno)

        # 3. Standard Syslog fallback
        return self._normalize_syslog(line, lineno)

    def _normalize_json(self, data: dict[str, Any], lineno: int) -> CanonicalEvent:
        # OSQuery
        if "name" in data and "columns" in data:
            columns = data.get("columns", {})
            name = data.get("name", "")
            
            event_type = EventType.other
            if "process" in name or "exec" in name:
                event_type = EventType.process_create
            elif "socket" in name or "connection" in name:
                event_type = EventType.network_connection
            elif "file" in name:
                event_type = EventType.file_access
                
            ts = _parse_timestamp(data.get("calendarTime", columns.get("time")))
            
            return CanonicalEvent(
                event_id=str(data.get("hostIdentifier", "linux_host")) + f"_{lineno}",
                raw_event_id=str(lineno),
                timestamp=ts,
                source_type="osquery",
                src_entity=columns.get("username", columns.get("uid", "root")),
                dst_entity=columns.get("remote_address", columns.get("host")),
                process_name=columns.get("path"),
                command_line=columns.get("cmdline"),
                event_type=event_type,
                extra=columns
            )
            
        # Journald / Generic JSON
        ts_str = data.get("timestamp", data.get("@timestamp", data.get("calendarTime")))
        timestamp = _parse_timestamp(ts_str)
        message = data.get("message", data.get("msg", ""))
        
        event_type = EventType.other
        if "accepted" in message.lower() or "session opened" in message.lower():
            event_type = EventType.logon
        elif "failed" in message.lower() or "authentication failure" in message.lower():
            event_type = EventType.logon_failed
        elif "sudo" in message.lower() or "exec" in message.lower():
            event_type = EventType.process_create
            
        return CanonicalEvent(
            event_id=data.get("id", f"journald_{lineno}"),
            raw_event_id=str(lineno),
            timestamp=timestamp,
            source_type="journald",
            src_entity=data.get("user", data.get("uid", "root")),
            dst_entity=data.get("host", data.get("hostname")),
            process_name=data.get("process", data.get("appname")),
            command_line=message,
            event_type=event_type,
            extra=data
        )

    def _normalize_auditd(self, kv: dict[str, str], lineno: int) -> CanonicalEvent:
        event_type = EventType.other
        syscall = kv.get("syscall")
        if syscall == "59" or kv.get("type") == "EXECVE": # execve
            event_type = EventType.process_create
            
        timestamp = _parse_timestamp(kv.get("msg"))
        exe = kv.get("exe", kv.get("comm"))
        
        return CanonicalEvent(
            event_id=kv.get("ses", f"auditd_{lineno}"),
            raw_event_id=str(lineno),
            timestamp=timestamp,
            source_type="auditd",
            src_entity=kv.get("auid", kv.get("uid", "root")),
            dst_entity=kv.get("addr"),
            process_name=exe,
            command_line=kv.get("exe"),
            event_type=event_type,
            extra=kv
        )

    def _normalize_syslog(self, line: str, lineno: int) -> CanonicalEvent:
        # Simple regex parse for syslog
        match = re.match(r'^([A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+([^\[:]+)(?:\[(\d+)\])?:?\s*(.*)$', line)
        if match:
            ts_str, host, proc, pid, msg = match.groups()
            timestamp = _parse_timestamp(ts_str)
        else:
            timestamp = datetime.now(UTC)
            host = "linux_host"
            proc = "syslog"
            msg = line
            
        event_type = EventType.other
        if "accepted" in msg.lower() or "session opened" in msg.lower():
            event_type = EventType.logon
        elif "failed" in msg.lower() or "authentication failure" in msg.lower():
            event_type = EventType.logon_failed
        elif "sudo" in msg.lower() or "exec" in msg.lower():
            event_type = EventType.process_create
            
        return CanonicalEvent(
            event_id=f"syslog_{lineno}",
            raw_event_id=str(lineno),
            timestamp=timestamp,
            source_type="syslog",
            src_entity=host,
            process_name=proc,
            command_line=msg,
            event_type=event_type,
            extra={"message": msg}
        )
