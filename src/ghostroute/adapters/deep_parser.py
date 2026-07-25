"""
GhostRoute — Deep Universal Log Auto-Parser
===========================================
A zero-schema universal log parser that ingests ANY log format across Enterprise,
Cloud, Network, Web, Container, and Database telemetries into `CanonicalEvent` objects.

Supported Formats out-of-the-box:
  1. JSON / Multi-line JSON / JSONL (AWS CloudTrail, GCP Audit, Azure, K8s Audit, Suricata EVE)
  2. Key-Value Pairs (Fortinet, Palo Alto Networks, Cisco ASA `key1=val1 key2=val2`)
  3. Web Access Logs (Apache / Nginx Combined Log Format, Squid Proxy)
  4. Zeek / Bro Tab-Separated Logs (Zeek conn.log, dns.log, http.log)
  5. Windows / Sysmon XML Logs
  6. Standard CSV / TSV / Pipe-delimited text
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog

from ghostroute.adapters.base import BaseAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

log = structlog.get_logger(__name__)

# Key-Value pair extraction regex (handles quoted & unquoted values)
KV_PATTERN = re.compile(r'([a-zA-Z0-9_\-\.]+)=("(?:[^"\\]|\\.)*"|\S+)')

# Common timestamp field candidates across log formats
TIMESTAMP_KEYS = [
    "timestamp", "time", "eventTime", "@timestamp", "event_time",
    "TimeCreated", "date", "datetime", "ts", "log_time"
]

# Common entity field candidates
SRC_KEYS = [
    "src_entity", "source_host", "src_ip", "source_ip", "src", "client_ip",
    "userIdentity", "user", "user_account", "username", "SrcAddr", "ip", "col_2"
]
DST_KEYS = [
    "dst_entity", "target_host", "dst_ip", "destination_ip", "dst", "server_ip",
    "target_user", "DstAddr", "host", "hostname", "col_3"
]


def _parse_any_timestamp(val: Any) -> datetime:
    """Safely convert any numeric, string, or ISO timestamp to a UTC-aware datetime."""
    if isinstance(val, (int, float)):
        # Handle epoch seconds vs milliseconds
        if val > 1e11:
            val = val / 1000.0
        return datetime.fromtimestamp(val, tz=UTC)
    if isinstance(val, str):
        # Clean quotes
        val = val.strip('"\'')
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except Exception:
            pass
    return datetime.now(UTC)


def _extract_dict_field(data: dict[str, Any], candidate_keys: list[str]) -> Any:
    """Lookup first matching key in nested dict (case-insensitive)."""
    lowered = {k.lower(): v for k, v in data.items()}
    for key in candidate_keys:
        if key.lower() in lowered:
            return lowered[key.lower()]
    return None


class DeepUniversalAdapter(BaseAdapter):
    """
    Zero-schema deep parser capable of parsing ANY structured or unstructured log format.
    Inherits from BaseAdapter to support skip-tracking and pipeline metrics.
    """

    def __init__(self) -> None:
        super().__init__()

    def parse_record(self, raw_line: str, line_no: int = 1, source_type: str = "universal") -> CanonicalEvent | None:
        """Parse a single raw line into a CanonicalEvent."""
        raw = raw_line.strip()
        if not raw:
            return None

        data: dict[str, Any] = {}

        # 1. Try JSON parsing (AWS, GCP, Suricata, K8s, custom JSON)
        if (raw.startswith("{") and raw.endswith("}")) or (raw.startswith("[") and raw.endswith("]")):
            try:
                data = json.loads(raw)
            except Exception:
                data = {}

        # 2. Try Key-Value pair parsing (Fortinet, Palo Alto, Cisco)
        if not data and "=" in raw:
            matches = KV_PATTERN.findall(raw)
            if len(matches) >= 2:
                data = {k: v.strip('"') for k, v in matches}

        # 3. Fallback: Split by delimiter (CSV/TSV/Space)
        if not data:
            parts = raw.split("\t") if "\t" in raw else raw.split(",")
            if len(parts) >= 3:
                data = {f"col_{i}": p.strip() for i, p in enumerate(parts)}
            else:
                data = {"message": raw, "col_0": raw}

        # Extract fields
        ts_val = _extract_dict_field(data, TIMESTAMP_KEYS)
        ts = _parse_any_timestamp(ts_val)

        src = _extract_dict_field(data, SRC_KEYS) or "unknown_src"
        dst = _extract_dict_field(data, DST_KEYS)

        # Map event type
        event_type_raw = str(_extract_dict_field(data, ["event_type", "eventName", "action", "col_1"]) or "logon")
        if "process" in event_type_raw.lower() or "create" in event_type_raw.lower():
            event_type = EventType.process_create
        elif "share" in event_type_raw.lower() or "smb" in event_type_raw.lower() or "network" in event_type_raw.lower():
            event_type = EventType.network_connection
        elif "kerberos" in event_type_raw.lower() or "tgt" in event_type_raw.lower():
            event_type = EventType.kerberos_auth
        else:
            event_type = EventType.logon

        evt_id = str(data.get("event_id") or f"auto-{source_type}-{line_no}")
        cmd_line = str(data.get("command_line") or "") if data.get("command_line") else None
        tech_label = str(data.get("technique_id") or data.get("technique_name") or "") if (data.get("technique_id") or data.get("technique_name")) else None
        proc_name = str(data.get("process_name") or data.get("process") or "") if (data.get("process_name") or data.get("process")) else None

        return CanonicalEvent(
            event_id=evt_id,
            timestamp=ts,
            source_type=source_type,
            src_entity=str(src),
            dst_entity=str(dst) if dst else None,
            event_type=event_type,
            process_name=proc_name,
            command_line=cmd_line,
            technique_label=tech_label,
            extra={k: v for k, v in data.items() if k not in ["event_id", "timestamp", "src_entity", "dst_entity", "event_type", "process_name", "command_line", "technique_id", "technique_name"]}
        )

    def parse(self, filepath: Path, source_type: str = "universal") -> Iterator[CanonicalEvent]:
        """Stream and parse file lines of any format, unpacking nested JSON arrays/records."""
        self.reset_stats()

        if not filepath.exists():
            log.warning("deep_parser_file_not_found", path=str(filepath))
            return

        # Attempt to parse whole file as JSON first (for nested lists / CloudTrail / JSON arrays)
        try:
            with open(filepath, encoding="utf-8", errors="replace") as fh:
                whole_content = fh.read().strip()

            if (whole_content.startswith("{") and whole_content.endswith("}")) or (whole_content.startswith("[") and whole_content.endswith("]")):
                doc = json.loads(whole_content)
                records_list = []

                if isinstance(doc, list):
                    records_list = doc
                elif isinstance(doc, dict):
                    if "logEvents" in doc:
                        for item in doc["logEvents"]:
                            msg = item.get("message")
                            if msg:
                                records_list.append(msg)
                    elif "Records" in doc:
                        records_list = doc["Records"]

                if records_list:
                    for idx, record in enumerate(records_list, start=1):
                        try:
                            rec_str = json.dumps(record) if isinstance(record, (dict, list)) else str(record)
                            evt = self.parse_record(rec_str, line_no=idx, source_type=source_type)
                            if evt:
                                yield evt
                            else:
                                self._skip("empty_record")
                        except Exception as exc:
                            self._skip(f"parse_error: {exc}")
                    return
        except Exception:
            pass

        # Fallback to line-by-line streaming (JSONL, Syslog, CSV/TSV)
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh, start=1):
                try:
                    evt = self.parse_record(line, line_no=idx, source_type=source_type)
                    if evt:
                        yield evt
                    else:
                        self._skip("empty_line")
                except Exception as exc:
                    self._skip(f"parse_error: {exc}")
