"""
GhostRoute — LOLBAS Configuration & Reference Validator
=========================================================
Validates LOLBAS entries, command structures, missing parameters,
and verifies cross-reference linkages across OSSEM, Windows Events, and ATT&CK.
"""

from __future__ import annotations

from typing import Any, List, Optional
import structlog

from knowledge_packs.lolbas.models import LolbasEntry

log = structlog.get_logger(__name__)

VALID_CAPABILITIES = {
    "execution",
    "download",
    "upload",
    "credential access",
    "discovery",
    "persistence",
    "privilege escalation",
    "defense evasion",
    "lateral movement",
    "collection",
    "exfiltration",
    "impact",
}


class LolbasValidator:
    """
    Validation engine ensuring LOLBAS entries comply with schema and reference specifications.
    """

    def validate_entry(
        self,
        entry: LolbasEntry,
        attack_pack: Optional[Any] = None,
        win_pack: Optional[Any] = None,
        ossem_pack: Optional[Any] = None,
    ) -> List[str]:
        """
        Verify metadata integrity and cross-references for a LolbasEntry definition.
        """
        errors: List[str] = []
        name = entry.name.lower()

        # 1. Base Parameter Checks
        if not entry.name or not entry.name.strip():
            errors.append("LOLBAS entry name cannot be empty.")
        if not entry.description or not entry.description.strip():
            errors.append(f"[{name}] Missing description.")
        if not entry.executable_path or not entry.executable_path.strip():
            errors.append(f"[{name}] Missing typical executable path.")

        # 2. Capabilities Checks
        if not entry.capabilities:
            errors.append(f"[{name}] Declared without any capability.")
        for cap in entry.capabilities:
            if cap.lower() not in VALID_CAPABILITIES:
                errors.append(f"[{name}] Declared with invalid capability: '{cap}'")

        # 3. Command Examples Checks
        if not entry.commands:
            errors.append(f"[{name}] Missing command execution examples.")
        for cmd in entry.commands:
            if not cmd.command or not cmd.command.strip():
                errors.append(f"[{name}] Contains an empty command string execution example.")

        # 4. Cross-Pack References Validation
        # Check Windows Event references
        if win_pack:
            for mapping in entry.windows_events:
                for eid in mapping.event_ids:
                    try:
                        evt = win_pack.query_service.get_event(eid)
                        if not evt:
                            errors.append(f"[{name}] Mapped to non-existent Windows Event ID: '{eid}'")
                    except Exception as exc:
                        log.debug("win_pack_validation_skipped", error=str(exc))

        # Check OSSEM fields references
        if ossem_pack:
            for OSSEM_f in entry.ossem.mapped_fields.values():
                try:
                    meta = ossem_pack.query_service.get_field(OSSEM_f)
                    if not meta:
                        errors.append(f"[{name}] Mapped to invalid OSSEM CDM field: '{OSSEM_f}'")
                except Exception as exc:
                    log.debug("ossem_pack_validation_skipped", error=str(exc))

        # Check ATT&CK techniques references
        if attack_pack:
            for tech_id in entry.attack.techniques:
                try:
                    tech = attack_pack.get_technique(tech_id)
                    if not tech:
                        errors.append(f"[{name}] Linked to broken ATT&CK technique reference: '{tech_id}'")
                except Exception as exc:
                    log.debug("attack_pack_validation_skipped", error=str(exc))

        return errors
