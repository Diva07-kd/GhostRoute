"""
GhostRoute — Container Telemetry Adapter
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


def _parse_timestamp(raw: str | int | None) -> datetime:
    if not raw:
        return datetime.now(UTC)
    try:
        if isinstance(raw, int):
            return datetime.fromtimestamp(raw, UTC)
        dt = dateutil_parser.parse(str(raw))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return datetime.now(UTC)


class ContainerTelemetryAdapter(BaseAdapter):
    """
    Adapter for Kubernetes Audit Logs, API Server Logs, Docker Events, and runtime logs.
    Normalizes container events to CanonicalEvent.
    """

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        log.info("container_telemetry_parse_start", path=str(filepath))
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    yield self._normalize_record(data, lineno)
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _normalize_record(self, data: dict[str, Any], lineno: int) -> CanonicalEvent:
        # 1. Kubernetes Audit Logs
        if "verb" in data and "requestURI" in data:
            ts = _parse_timestamp(data.get("stageTimestamp", data.get("requestReceivedTimestamp")))
            user = data.get("user", {}).get("username", "K8S-SYSTEM")
            src_ips = data.get("sourceIPs", ["0.0.0.0"])
            src_ip = src_ips[0] if src_ips else "0.0.0.0"
            verb = data.get("verb", "")
            resource = data.get("objectRef", {}).get("resource", "API")
            res_name = data.get("objectRef", {}).get("name", "")
            
            event_type = EventType.other
            if verb == "create" and resource == "pods":
                event_type = EventType.process_create
                
            return CanonicalEvent(
                event_id=data.get("auditID", f"k8s_{lineno}"),
                raw_event_id=str(lineno),
                timestamp=ts,
                source_type="k8s_audit",
                src_entity=user,
                dst_entity=src_ip,
                command_line=f"K8s Audit: {verb} {resource}/{res_name} via {data.get('requestURI')}",
                event_type=event_type,
                extra=data
            )
            
        # 2. Docker Events
        if "action" in data and "actor" in data:
            ts = _parse_timestamp(data.get("time", data.get("timeNano")))
            action = data.get("action", "")
            actor_id = data.get("actor", {}).get("id", "Docker-Daemon")
            actor_name = data.get("actor", {}).get("attributes", {}).get("name", actor_id)
            
            event_type = EventType.other
            if action == "start":
                event_type = EventType.process_create
                
            return CanonicalEvent(
                event_id=f"docker_{actor_id}_{lineno}",
                raw_event_id=str(lineno),
                timestamp=ts,
                source_type="docker",
                src_entity=actor_name,
                command_line=f"Docker Container Event: {action} on {actor_name}",
                event_type=event_type,
                extra=data
            )
            
        # Fallback
        return CanonicalEvent(
            event_id=f"container_generic_{lineno}",
            raw_event_id=str(lineno),
            timestamp=datetime.now(UTC),
            source_type="container_telemetry",
            src_entity="container_runtime",
            command_line=str(data),
            event_type=EventType.other,
            extra=data
        )
