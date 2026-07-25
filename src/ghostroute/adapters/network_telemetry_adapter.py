"""
GhostRoute — Network Telemetry Adapter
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


def _parse_timestamp(raw: str | float | None) -> datetime:
    if not raw:
        return datetime.now(UTC)
    try:
        # Check if float Unix timestamp
        if isinstance(raw, (int, float)):
            return datetime.fromtimestamp(float(raw), UTC)
        # Check if string representation of float
        try:
            val = float(raw)
            return datetime.fromtimestamp(val, UTC)
        except ValueError:
            pass
        dt = dateutil_parser.parse(str(raw))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return datetime.now(UTC)


class NetworkTelemetryAdapter(BaseAdapter):
    """
    Adapter for Zeek, Suricata, NetFlow, and other structured network logs.
    Normalizes them to CanonicalEvent.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        log.info("network_telemetry_parse_start", path=str(filepath))
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    # Parse TSV/JSON Zeek formats or EVE Suricata JSON
                    if line.startswith("{"):
                        data = json.loads(line)
                        yield self._normalize_json(data, lineno)
                    elif line.startswith("#") or "\t" in line:
                        # TSV Zeek format parsing
                        if line.startswith("#"):
                            continue
                        parts = line.split("\t")
                        yield self._normalize_zeek_tsv(parts, lineno)
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _normalize_json(self, data: dict[str, Any], lineno: int) -> CanonicalEvent:
        # 1. Suricata EVE JSON
        if "event_type" in data and ("src_ip" in data or "dest_ip" in data):
            ts = _parse_timestamp(data.get("timestamp"))
            src_ip = data.get("src_ip", "0.0.0.0")
            dest_ip = data.get("dest_ip", "0.0.0.0")
            
            event_type = EventType.network_connection
            command_line = f"Suricata EVE - {data.get('event_type')} flow"
            
            # DNS/HTTP details override
            if "dns" in data:
                dns = data.get("dns", {})
                command_line = f"DNS Query: {dns.get('rrname')} ({dns.get('rrtype')})"
            elif "http" in data:
                http = data.get("http", {})
                command_line = f"HTTP Request: {http.get('http_method')} {http.get('url')}"
            elif "smb" in data:
                smb = data.get("smb", {})
                command_line = f"SMB Share: {smb.get('share')} - {smb.get('command')}"
                
            return CanonicalEvent(
                event_id=data.get("flow_id", f"suricata_{lineno}"),
                raw_event_id=str(lineno),
                timestamp=ts,
                source_type="suricata",
                src_entity=src_ip,
                dst_entity=dest_ip,
                command_line=command_line,
                event_type=event_type,
                extra=data
            )
            
        # 2. Zeek JSON conn/dns/http log
        ts_val = data.get("ts")
        timestamp = _parse_timestamp(ts_val)
        
        # Resolve network entities
        src_ip = data.get("id.orig_h", data.get("src_ip", "0.0.0.0"))
        dest_ip = data.get("id.resp_h", data.get("dest_ip", "0.0.0.0"))
        
        # Zeek commands
        if "query" in data: # dns
            command_line = f"Zeek DNS Query: {data.get('query')}"
        elif "host" in data: # http
            command_line = f"Zeek HTTP Request: {data.get('method')} {data.get('host')}{data.get('uri')}"
        elif "service" in data: # conn
            command_line = f"Zeek Network Connection: {data.get('proto')} / {data.get('service')}"
        else:
            command_line = "Zeek Network Flow"
            
        return CanonicalEvent(
            event_id=data.get("uid", f"zeek_{lineno}"),
            raw_event_id=str(lineno),
            timestamp=timestamp,
            source_type="zeek",
            src_entity=src_ip,
            dst_entity=dest_ip,
            command_line=command_line,
            event_type=EventType.network_connection,
            extra=data
        )

    def _normalize_zeek_tsv(self, parts: list[str], lineno: int) -> CanonicalEvent:
        # Fallback raw parser mapping common column indexes for conn.log:
        # ts (0), uid (1), id.orig_h (2), id.orig_p (3), id.resp_h (4), id.resp_p (5), proto (6), service (7)
        timestamp = _parse_timestamp(parts[0]) if parts else datetime.now(UTC)
        uid = parts[1] if len(parts) > 1 else f"zeek_tsv_{lineno}"
        src_ip = parts[2] if len(parts) > 2 else "0.0.0.0"
        dest_ip = parts[4] if len(parts) > 4 else "0.0.0.0"
        proto = parts[6] if len(parts) > 6 else "tcp"
        service = parts[7] if len(parts) > 7 else "other"
        
        return CanonicalEvent(
            event_id=uid,
            raw_event_id=str(lineno),
            timestamp=timestamp,
            source_type="zeek",
            src_entity=src_ip,
            dst_entity=dest_ip,
            command_line=f"Zeek TSV Flow: {proto}/{service}",
            event_type=EventType.network_connection,
            extra={"proto": proto, "service": service}
        )
