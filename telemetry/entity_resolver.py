"""
GhostRoute — Telemetry Entity Resolver
=========================================
Unifies multi-vendor identifiers for Host, Account, Process, and IP
into single canonical identity profiles.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from telemetry.models import EntityReference, CanonicalTelemetry


class EntityResolver:
    """
    Resolves vendor telemetry fields to canonical entities with structured key identities.
    """

    def resolve_host(self, hostname: str) -> EntityReference:
        # Standardize hostname: lowercase and strip domain suffix
        clean_host = hostname.lower().split(".")[0].strip()
        return EntityReference(
            entity_type="Host",
            identity=f"host:{clean_host}",
            attributes={"hostname": clean_host},
        )

    def resolve_user(self, username: str) -> EntityReference:
        # Standardize username: lowercase, remove domain prefix
        clean_user = username.lower().split("\\")[-1].strip()
        return EntityReference(
            entity_type="Account",
            identity=f"user:{clean_user}",
            attributes={"username": clean_user},
        )

    def resolve_process(self, path: str, pid: Optional[int] = None) -> EntityReference:
        clean_path = path.lower().replace("/", "\\").strip()
        binary = clean_path.split("\\")[-1]
        ident = f"process:{binary}"
        if pid is not None:
            ident += f":{pid}"
        return EntityReference(
            entity_type="Process",
            identity=ident,
            attributes={"path": clean_path, "binary": binary, "pid": pid},
        )

    def resolve_ip(self, ip_address: str) -> EntityReference:
        clean_ip = ip_address.strip()
        return EntityReference(
            entity_type="IP",
            identity=f"ip:{clean_ip}",
            attributes={"ip": clean_ip},
        )

    def extract_entities(self, event: CanonicalTelemetry) -> List[EntityReference]:
        """Extract and resolve all active entities from a CanonicalTelemetry event."""
        entities = []
        if event.host and event.host != "Unknown":
            entities.append(self.resolve_host(event.host))
        if event.user:
            entities.append(self.resolve_user(event.user))
        if event.process_path:
            entities.append(self.resolve_process(event.process_path, event.pid))
        if event.source_ip:
            entities.append(self.resolve_ip(event.source_ip))
        if event.dest_ip:
            entities.append(self.resolve_ip(event.dest_ip))
        return entities
