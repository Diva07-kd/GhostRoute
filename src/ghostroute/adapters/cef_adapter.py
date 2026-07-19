"""
GhostRoute — CEF Adapter
=========================
Parses Common Event Format (CEF) log lines into CanonicalEvent objects.

CEF is produced by: ArcSight, FortiGate, Cisco ASA, Palo Alto, Check Point,
McAfee ESM, and many other enterprise security appliances.

CEF format:
  CEF:Version|Device Vendor|Device Product|Device Version|SignatureID|Name|Severity|Extensions

Example:
  CEF:0|Palo Alto|Firewall|8.1|2|traffic|5|src=10.0.0.1 dst=192.168.1.5 spt=443 dpt=80
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import structlog

from ghostroute.adapters.base import BaseAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# CEF Extension key aliases → standard names
# ---------------------------------------------------------------------------
_EXT_ALIASES: dict[str, str] = {
    "src": "src_ip",
    "sourceAddress": "src_ip",
    "shost": "src_host",
    "sourceHostName": "src_host",
    "dst": "dst_ip",
    "destinationAddress": "dst_ip",
    "dhost": "dst_host",
    "destinationHostName": "dst_host",
    "spt": "src_port",
    "sourcePort": "src_port",
    "dpt": "dst_port",
    "destinationPort": "dst_port",
    "suser": "src_user",
    "sourceUserName": "src_user",
    "duser": "dst_user",
    "destinationUserName": "dst_user",
    "sproc": "src_proc",
    "sourceProcessName": "src_proc",
    "dproc": "dst_proc",
    "destinationProcessName": "dst_proc",
    "act": "action",
    "deviceAction": "action",
    "msg": "message",
    "cs1": "reason",
    "cs2": "filename",
    "fname": "filename",
    "filePath": "filepath",
    "request": "url",
    "requestURL": "url",
    "app": "protocol",
    "applicationProtocol": "protocol",
    "rt": "receipt_time",
    "deviceReceiptTime": "receipt_time",
    "start": "start_time",
    "end": "end_time",
    "cnt": "event_count",
    "in": "bytes_in",
    "out": "bytes_out",
    "proto": "transport",
    "transportProtocol": "transport",
}

# CEF Name → EventType heuristics
_NAME_PATTERNS: list[tuple[re.Pattern, EventType]] = [
    (re.compile(r"\b(login|logon|auth|sign.?in)\b", re.I), EventType.logon),
    (re.compile(r"\b(fail|deny|reject|block)\b", re.I), EventType.logon_failed),
    (re.compile(r"\b(process|exec|spawn|launch|run)\b", re.I), EventType.process_create),
    (re.compile(r"\b(connect|traffic|flow|session)\b", re.I), EventType.network_connection),
    (re.compile(r"\b(install|service|daemon)\b", re.I), EventType.service_install),
    (re.compile(r"\b(file|read|write|open|delete|modify)\b", re.I), EventType.file_access),
]


def _classify_cef_name(name: str, signature_id: str) -> EventType:
    """Map CEF event name/signature to EventType."""
    for pat, etype in _NAME_PATTERNS:
        if pat.search(name):
            return etype
    return EventType.other


def _parse_cef_extensions(ext_str: str) -> dict[str, str]:
    """Parse the CEF extension section into a dictionary."""
    result: dict[str, str] = {}
    # CEF extension: key=value pairs, values may contain spaces if followed by another key=
    # Pattern: key=value where value ends at next key= or end of string
    pattern = re.compile(r"(\w+)=((?:(?!\w+=).)*)", re.DOTALL)
    for m in pattern.finditer(ext_str):
        key = m.group(1).strip()
        val = m.group(2).strip()
        std_key = _EXT_ALIASES.get(key, key)
        result[std_key] = val
    return result


def _parse_cef_timestamp(raw: str | None) -> datetime:
    """Try to parse CEF receipt_time or start_time."""
    if not raw:
        return datetime.now(UTC)
    # Try epoch milliseconds
    try:
        ts_ms = int(raw)
        return datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC)
    except (ValueError, OSError):
        pass
    # Try ISO format
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        pass
    return datetime.now(UTC)


class CefAdapter(BaseAdapter):
    """
    Parse CEF log files (one CEF event per line) into CanonicalEvent objects.

    Suitable for: FortiGate, ArcSight, Cisco ASA, Palo Alto, Check Point,
                  McAfee ESM, IBM QRadar export files.
    """

    SOURCE_TYPE = "cef"

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Yield CanonicalEvent for each CEF line."""
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line or not line.startswith("CEF:"):
                    # Allow syslog prefix: "<pri>timestamp host CEF:..."
                    cef_idx = line.find("CEF:")
                    if cef_idx == -1:
                        self._skip(f"not_cef_line_{lineno}")
                        continue
                    line = line[cef_idx:]
                try:
                    event = self._parse_cef_line(line)
                    if event:
                        yield event
                    else:
                        self._skip(f"cef_parse_returned_none_{lineno}")
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _parse_cef_line(self, line: str) -> CanonicalEvent | None:
        """Parse one CEF line into a CanonicalEvent."""
        # Remove "CEF:" prefix and split on unescaped pipes
        # The format is: CEF:ver|vendor|product|dev_ver|sig_id|name|severity|extensions
        body = line[4:]  # strip "CEF:"
        # Split on | that are not escaped (\|)
        parts = re.split(r"(?<!\\)\|", body)
        if len(parts) < 7:
            return None

        _version = parts[0]
        vendor = parts[1]
        product = parts[2]
        _dev_version = parts[3]
        signature_id = parts[4]
        name = parts[5]
        severity_str = parts[6]
        ext_str = "|".join(parts[7:]) if len(parts) > 7 else ""

        # Unescape pipes in extension
        ext_str = ext_str.replace(r"\|", "|")

        ext = _parse_cef_extensions(ext_str)

        # Determine event type
        event_type = _classify_cef_name(name, signature_id)

        # Determine timestamp
        ts = _parse_cef_timestamp(ext.get("receipt_time") or ext.get("start_time"))

        # Entities
        src_entity = (
            ext.get("src_user")
            or ext.get("src_host")
            or ext.get("src_ip")
            or "unknown"
        )
        dst_entity = (
            ext.get("dst_user")
            or ext.get("dst_host")
            or ext.get("dst_ip")
            or None
        )

        # Severity → numerical
        try:
            _sev = int(severity_str)
        except ValueError:
            _sev = 5

        return CanonicalEvent(
            event_id=str(uuid.uuid4()),
            source_type=self.SOURCE_TYPE,
            timestamp=ts,
            event_type=event_type,
            src_entity=src_entity,
            dst_entity=dst_entity,
            process_name=ext.get("src_proc") or ext.get("dst_proc"),
            command_line=ext.get("message") or ext.get("url"),
            raw={
                "vendor": vendor,
                "product": product,
                "signature_id": signature_id,
                "name": name,
                "severity": severity_str,
                **ext,
            },
        )
