"""
GhostRoute — OSSEM Canonical Event Builder
============================================
Parses flat dot-notation dictionaries and instantiates the nested,
strongly-typed immutable Pydantic Event schema.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import structlog

from knowledge_packs.ossem_pack.models import (
    Authentication,
    Cloud,
    DNS,
    Event,
    File,
    Host,
    Kernel,
    Network,
    Process,
    Registry,
    Service,
    User,
)

log = structlog.get_logger(__name__)


class CanonicalEventBuilder:
    """
    Assembles a complete, nested Pydantic Event model from a mapped flat dictionary.
    """

    def build_event(
        self,
        mapped_data: Dict[str, Any],
        provider_name: str,
        event_code_mapping: Optional[tuple[str, str]] = None,
    ) -> Event:
        """
        Assemble the final Event model from flat canonical keys.
        """
        # Separate root fields from nested entity fields
        root_data: Dict[str, Any] = {}
        nested_buckets: Dict[str, Dict[str, Any]] = {}
        unmapped_fields: Dict[str, Any] = {}

        for key, val in mapped_data.items():
            if key.startswith("unmapped."):
                raw_k = key.split(".", 1)[1]
                unmapped_fields[raw_k] = val
            elif "." in key:
                entity, field = key.split(".", 1)
                nested_buckets.setdefault(entity, {})[field] = val
            else:
                root_data[key] = val

        # Populate mandatory root parameters
        event_id = root_data.get("event_id") or root_data.get("unmapped.event_id") or "evt-" + str(hash(root_data.get("timestamp", "")))
        timestamp = root_data.get("timestamp") or "1970-01-01T00:00:00.000Z"
        event_code = root_data.get("event_code")

        # Resolve ATT&CK mappings if provided
        attack_ds = None
        attack_dc = None
        if event_code_mapping:
            attack_ds, attack_dc = event_code_mapping

        # Instantiate nested sub-models
        host = Host(**nested_buckets["host"]) if "host" in nested_buckets else None
        process = Process(**nested_buckets["process"]) if "process" in nested_buckets else None
        user = User(**nested_buckets["user"]) if "user" in nested_buckets else None
        file = File(**nested_buckets["file"]) if "file" in nested_buckets else None
        registry = Registry(**nested_buckets["registry"]) if "registry" in nested_buckets else None
        network = Network(**nested_buckets["network"]) if "network" in nested_buckets else None
        auth = Authentication(**nested_buckets["auth"]) if "auth" in nested_buckets else None
        service = Service(**nested_buckets["service"]) if "service" in nested_buckets else None
        dns = DNS(**nested_buckets["dns"]) if "dns" in nested_buckets else None
        cloud = Cloud(**nested_buckets["cloud"]) if "cloud" in nested_buckets else None
        kernel = Kernel(**nested_buckets["kernel"]) if "kernel" in nested_buckets else None

        return Event(
            event_id=str(event_id),
            timestamp=str(timestamp),
            provider=provider_name,
            event_code=event_code,
            event_name=root_data.get("event_name"),
            host=host,
            process=process,
            user=user,
            file=file,
            registry=registry,
            network=network,
            auth=auth,
            service=service,
            dns=dns,
            cloud=cloud,
            kernel=kernel,
            attack_data_source=attack_ds,
            attack_data_component=attack_dc,
            unmapped_fields=unmapped_fields,
        )
