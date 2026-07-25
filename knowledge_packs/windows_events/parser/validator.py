"""
GhostRoute — Windows Event Metadata & Reference Validator
==========================================================
Validates event metadata definitions, severity levels, channel parameters,
and verifies integrity of OSSEM and MITRE ATT&CK reference linkages.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set

import structlog

from knowledge_packs.windows_events.models import WindowsEventMetadata

log = structlog.get_logger(__name__)

VALID_SEVERITIES = {"Low", "Medium", "High", "Critical", "Informational"}
VALID_CHANNELS = {
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-NTLM/Operational",
    "Directory Service",
}


class WindowsEventValidator:
    """
    Validation engine ensuring Windows event dictionaries comply with schema formats.
    """

    def validate_event(
        self,
        event: WindowsEventMetadata,
        attack_pack: Optional[Any] = None,
        ossem_pack: Optional[Any] = None,
    ) -> List[str]:
        """
        Verify metadata integrity and cross-references for a WindowsEventMetadata definition.
        """
        errors: List[str] = []

        # 1. Base Field Integrity
        if not event.event_id or not event.event_id.isdigit():
            errors.append(f"Invalid Event ID format: '{event.event_id}' (Must be positive integer string)")

        if not event.description or not event.description.strip():
            errors.append(f"Event ID {event.event_id} missing description.")

        if event.severity not in VALID_SEVERITIES:
            errors.append(f"Event ID {event.event_id} has invalid severity level: '{event.severity}'")

        if event.channel not in VALID_CHANNELS:
            errors.append(f"Event ID {event.event_id} has invalid channel name: '{event.channel}'")

        # 2. OSSEM Mapping Validation
        if not event.ossem.event_name:
            errors.append(f"Event ID {event.event_id} missing OSSEM event name mapping.")

        # Check OSSEM field schema mapping paths (if ossem_pack is passed)
        if ossem_pack:
            try:
                for vendor_f, OSSEM_f in event.ossem.mapped_fields.items():
                    # Validate that OSSEM_f is in VALID_OSSEM_FIELDS or get_field is valid
                    meta = ossem_pack.query_service.get_field(OSSEM_f)
                    if not meta:
                        errors.append(f"Event ID {event.event_id} maps to invalid OSSEM field: '{OSSEM_f}'")
            except Exception as exc:
                log.debug("ossem_pack_validation_skipped", error=str(exc))

        # 3. MITRE ATT&CK Cross-Reference Validation
        if event.attack:
            if not event.attack.techniques:
                errors.append(f"Event ID {event.event_id} has empty ATT&CK technique reference list.")
            
            # Check technique validity against ATT&CK pack lookup indexes
            if attack_pack:
                for tech_id in event.attack.techniques:
                    try:
                        tech = attack_pack.get_technique(tech_id)
                        if not tech:
                            errors.append(f"Event ID {event.event_id} has broken ATT&CK technique reference: '{tech_id}'")
                    except Exception as exc:
                        log.debug("attack_pack_validation_skipped", error=str(exc))

        return errors
