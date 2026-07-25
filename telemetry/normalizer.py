"""
GhostRoute — Telemetry Ingestion Normalizer
=============================================
Maps and normalizes multi-vendor raw dictionary events (Sysmon, EVTX, Splunk, Elastic)
into canonical telemetry objects.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from telemetry.models import CanonicalTelemetry


class TelemetryNormalizer:
    """
    Translates raw vendor telemetry events into a unified vendor-neutral schema.
    """

    def normalize_event(self, data: Dict[str, Any], vendor: str) -> CanonicalTelemetry:
        """Map raw dictionary parameters to CanonicalTelemetry."""
        event_id = str(uuid.uuid4())
        timestamp = data.get("timestamp", data.get("@timestamp", data.get("date", "")))
        host = data.get("host", data.get("Computer", data.get("dest_host", "Unknown")))

        # Defaults
        user = data.get("user", data.get("AccountName", data.get("user_name")))
        process_name = data.get("process_name", data.get("Image", ""))
        if process_name and "\\" in process_name:
            process_name = process_name.split("\\")[-1]

        process_path = data.get("process_path", data.get("Image", data.get("process.path")))
        command_line = data.get("command_line", data.get("CommandLine", data.get("process.args")))
        
        # PIDs
        pid = data.get("pid", data.get("ProcessId"))
        ppid = data.get("ppid", data.get("ParentProcessId"))

        # Network
        source_ip = data.get("source_ip", data.get("src_ip", data.get("source.ip")))
        dest_ip = data.get("dest_ip", data.get("dest", data.get("destination.ip")))
        dest_port = data.get("dest_port", data.get("port", data.get("destination.port")))
        protocol = data.get("protocol", data.get("network.transport", "tcp"))

        # OSSEM & Event ID lookups
        ossem_f = data.get("ossem_fields", [])
        event_ids = [str(data.get("EventID", data.get("event.code", "")))]
        if not event_ids[0]:
            event_ids = []

        mapped_techniques = data.get("techniques", data.get("attack_techniques", []))
        mapped_det = data.get("canonical_detection_id")

        return CanonicalTelemetry(
            id=event_id,
            timestamp=str(timestamp),
            host=str(host),
            user=str(user) if user else None,
            process_name=str(process_name) if process_name else None,
            process_path=str(process_path) if process_path else None,
            command_line=str(command_line) if command_line else None,
            pid=int(pid) if pid is not None else None,
            ppid=int(ppid) if ppid is not None else None,
            source_ip=str(source_ip) if source_ip else None,
            dest_ip=str(dest_ip) if dest_ip else None,
            dest_port=int(dest_port) if dest_port is not None else None,
            protocol=str(protocol) if protocol else None,
            ossem_fields=list(ossem_f),
            event_ids=event_ids,
            vendor_source=vendor,
            mapped_techniques=list(mapped_techniques),
            mapped_canonical_detection=mapped_det,
        )
