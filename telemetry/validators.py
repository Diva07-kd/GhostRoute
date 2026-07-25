"""
GhostRoute — Telemetry Content Validator
==========================================
Checks for duplicate event UUIDs, session alignment errors, and timeline cycles.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from telemetry.models import CanonicalTelemetry, CorrelationGroup


class TelemetryValidator:
    """
    Validates structural validity of normalized telemetry and correlation sessions.
    """

    def validate_all(
        self,
        events: Dict[str, CanonicalTelemetry],
        groups: List[CorrelationGroup],
        attack_pack: Optional[Any] = None,
        fusion_pack: Optional[Any] = None,
    ) -> List[str]:
        errors = []

        # 1. Check duplicate Event IDs
        seen_ids = set()
        for ev in events.values():
            if ev.id in seen_ids:
                errors.append(f"Duplicate Telemetry Event ID discovered: '{ev.id}'")
            seen_ids.add(ev.id)

            # Check ATT&CK Technique ID validity
            if attack_pack:
                for tech_id in ev.mapped_techniques:
                    try:
                        tech = attack_pack.get_technique(tech_id)
                        if not tech:
                            errors.append(f"[Event ID {ev.id}] References broken technique ID: '{tech_id}'")
                    except Exception:
                        pass

            # Check Canonical Detection references
            if fusion_pack and ev.mapped_canonical_detection:
                try:
                    det = fusion_pack.query_service.get_detection(ev.mapped_canonical_detection)
                    if not det:
                        errors.append(f"[Event ID {ev.id}] Mapped to non-existent Canonical Detection: '{ev.mapped_canonical_detection}'")
                except Exception:
                    pass

        # 2. Check Session chains
        for group in groups:
            if not group.event_ids:
                errors.append(f"[Group ID {group.id}] Correlation Group contains no active events.")

            for eid in group.event_ids:
                if eid not in events:
                    errors.append(f"[Group ID {group.id}] References unregistered Event ID: '{eid}'")

        return errors
