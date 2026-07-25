"""
GhostRoute — Cloud Telemetry Adapter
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


class CloudTelemetryAdapter(BaseAdapter):
    """
    Adapter for AWS CloudTrail, Azure Activity, M365, Entra ID, and GCP Audit logs.
    Normalizes them to CanonicalEvent.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        log.info("cloud_telemetry_parse_start", path=str(filepath))
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    # Check for AWS Records array wrapping
                    if "Records" in data:
                        for idx, record in enumerate(data["Records"]):
                            yield self._normalize_record(record, f"{lineno}_{idx}")
                    else:
                        yield self._normalize_record(data, str(lineno))
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _normalize_record(self, data: dict[str, Any], record_id: str) -> CanonicalEvent:
        # AWS CloudTrail
        if "eventSource" in data and "eventName" in data:
            ts = _parse_timestamp(data.get("eventTime"))
            src_user = data.get("userIdentity", {}).get("arn", data.get("userIdentity", {}).get("userName", "AWS-SYSTEM"))
            src_ip = data.get("sourceIPAddress", "0.0.0.0")
            event_name = data.get("eventName", "")
            
            event_type = EventType.other
            if "login" in event_name.lower():
                event_type = EventType.logon
            elif "create" in event_name.lower() or "run" in event_name.lower():
                event_type = EventType.process_create
                
            return CanonicalEvent(
                event_id=data.get("eventID", f"aws_{record_id}"),
                raw_event_id=record_id,
                timestamp=ts,
                source_type="aws_cloudtrail",
                src_entity=src_user,
                dst_entity=src_ip,
                command_line=f"AWS API call: {data.get('eventSource')} - {event_name}",
                event_type=event_type,
                extra=data
            )
            
        # Azure Activity / Entra ID
        if "operationName" in data or "caller" in data or "category" in data:
            ts_str = data.get("eventTimestamp", data.get("time", data.get("createdDateTime")))
            ts = _parse_timestamp(ts_str)
            
            op_name = data.get("operationName", {}).get("value", data.get("operationName", ""))
            caller = data.get("caller", data.get("identity", {}).get("userPrincipalName", "Azure-SYSTEM"))
            
            event_type = EventType.other
            if "signin" in op_name.lower() or "login" in op_name.lower():
                event_type = EventType.logon
                
            return CanonicalEvent(
                event_id=data.get("id", data.get("correlationId", f"azure_{record_id}")),
                raw_event_id=record_id,
                timestamp=ts,
                source_type="azure_activity",
                src_entity=caller,
                dst_entity=data.get("resourceId"),
                command_line=f"Azure Operation: {op_name}",
                event_type=event_type,
                extra=data
            )
            
        # GCP Cloud Audit
        if "protoPayload" in data or "logName" in data:
            payload = data.get("protoPayload", {})
            ts = _parse_timestamp(data.get("timestamp"))
            
            auth_info = payload.get("authenticationInfo", {})
            src_user = auth_info.get("principalEmail", "GCP-SYSTEM")
            method = payload.get("methodName", "unknown_method")
            
            return CanonicalEvent(
                event_id=data.get("insertId", f"gcp_{record_id}"),
                raw_event_id=record_id,
                timestamp=ts,
                source_type="gcp_audit",
                src_entity=src_user,
                dst_entity=payload.get("requestMetadata", {}).get("callerIp"),
                command_line=f"GCP API: {method}",
                event_type=EventType.other,
                extra=data
            )
            
        # Fallback / generic cloud log
        return CanonicalEvent(
            event_id=f"cloud_generic_{record_id}",
            raw_event_id=record_id,
            timestamp=datetime.now(UTC),
            source_type="cloud_telemetry",
            src_entity="cloud_user",
            command_line=str(data),
            event_type=EventType.other,
            extra=data
        )
