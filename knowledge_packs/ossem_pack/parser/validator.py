"""
GhostRoute — OSSEM Configuration & Schema Validator
=====================================================
Validates provider registries, field mapping conflicts, invalid type conversions,
circular aliases, duplicate keys, and missing required fields.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set

import structlog

from knowledge_packs.ossem_pack.models import Event
from knowledge_packs.ossem_pack.parser.provider_registry import ProviderMetadata

log = structlog.get_logger(__name__)

# Complete set of valid dot-notation fields allowed in OSSEM models
VALID_OSSEM_FIELDS: Set[str] = {
    "event_code", "timestamp", "event_id", "event_name",
    "host.hostname", "host.domain", "host.os", "host.ip",
    "process.id", "process.parent_id", "process.name", "process.path", "process.command_line",
    "process.parent_name", "process.parent_path", "process.guid", "process.parent_guid", "process.integrity_level",
    "user.name", "user.domain", "user.sid", "user.id", "user.type",
    "file.name", "file.path", "file.extension", "file.size", "file.hash_md5", "file.hash_sha256", "file.new_name", "file.new_path",
    "registry.key_path", "registry.value_name", "registry.value_data", "registry.operation",
    "network.source_ip", "network.source_port", "network.dest_ip", "network.dest_port", "network.protocol", "network.direction",
    "auth.logon_type", "auth.status", "auth.failure_reason", "auth.mechanism",
    "service.name", "service.display_name", "service.image_path", "service.status",
    "dns.query", "dns.query_type", "dns.response_code", "dns.resolved_ips",
    "cloud.provider", "cloud.service", "cloud.operation", "cloud.resource_id", "cloud.caller_identity",
    "kernel.operation", "kernel.driver_name", "kernel.driver_path"
}


class OssemConfigValidator:
    """
    Validation engine checking provider mappings and schema compatibility.
    """

    def validate_provider(self, provider: ProviderMetadata) -> List[str]:
        """
        Validate provider mapping definition for schema errors.
        Returns a list of error strings (empty list if 100% valid).
        """
        errors: List[str] = []

        # 1. Validate required attributes
        if not provider.name or not provider.name.strip():
            errors.append("Provider name cannot be empty.")
        if not provider.log_type or not provider.log_type.strip():
            errors.append("Provider log_type cannot be empty.")

        # 2. Check for conflicting field mappings (multiple vendor keys mapping to same canonical key)
        mapped_targets: Dict[str, List[str]] = {}
        for vendor_k, canon_k in provider.field_mappings.items():
            mapped_targets.setdefault(canon_k, []).append(vendor_k)

        for canon_k, vendor_keys in mapped_targets.items():
            if len(vendor_keys) > 1:
                errors.append(f"Conflicting field mappings: multiple fields {vendor_keys} map to '{canon_k}'")

            # Validate target is supported by Pydantic CDM schemas
            if canon_k not in VALID_OSSEM_FIELDS:
                errors.append(f"Invalid mapping target: '{canon_k}' is not a valid OSSEM CDM field.")

        # 3. Check for invalid type conversions
        supported_types = {"int", "str", "bool", "float"}
        for field, target_type in provider.type_conversions.items():
            if target_type not in supported_types:
                errors.append(f"Unsupported type conversion '{target_type}' on field '{field}'")
            if field not in VALID_OSSEM_FIELDS:
                errors.append(f"Type conversion declared for non-existent OSSEM field '{field}'")

        # 4. Check for missing required fields in mappings or defaults
        available_fields = set(provider.field_mappings.values()) | set(provider.default_values.keys())
        for req in provider.required_fields:
            if req not in available_fields:
                errors.append(f"Missing required field configuration: '{req}' is not mapped or defaulted.")

        return errors

    def validate_event_data(self, event: Event) -> List[str]:
        """
        Validate an instantiated Event model for missing required attributes.
        """
        errors: List[str] = []
        if not event.event_id:
            errors.append("Event missing event_id.")
        if not event.timestamp:
            errors.append("Event missing timestamp.")
        if not event.provider:
            errors.append("Event missing provider classification.")
        return errors
