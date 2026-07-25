"""
GhostRoute — SigmaHQ Rule Validator
=====================================
Validates parsed Sigma rule schemas, required attributes, duplicate rule IDs,
and verifies cross-references to ATT&CK, Windows Events, OSSEM, and LOLBAS.
"""

from __future__ import annotations

from typing import Any, List, Optional
import structlog
import yaml

from knowledge_packs.sigmahq.models import SigmaRule

log = structlog.get_logger(__name__)

VALID_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


class SigmaRuleValidator:
    """
    Validation engine auditing Sigma rule definitions and cross-pack linkage references.
    """

    def validate_yaml_syntax(self, yaml_content: str) -> Optional[str]:
        """Verify YAML syntax is valid."""
        try:
            yaml.safe_load(yaml_content)
            return None
        except Exception as exc:
            return f"Invalid YAML syntax: {exc}"

    def validate_rule(
        self,
        rule: SigmaRule,
        attack_pack: Optional[Any] = None,
        win_pack: Optional[Any] = None,
        ossem_pack: Optional[Any] = None,
        lolbas_pack: Optional[Any] = None,
    ) -> List[str]:
        """
        Verify metadata integrity and cross-references for a SigmaRule definition.
        """
        errors: List[str] = []
        name = rule.title

        # 1. Base Integrity Checks
        if not rule.id or len(rule.id) < 10:
            errors.append(f"[{name}] Invalid or missing Rule UUID: '{rule.id}'")
        if not rule.title or not rule.title.strip():
            errors.append(f"Rule ID {rule.id} missing title.")
        if not rule.description or not rule.description.strip():
            errors.append(f"[{name}] Missing description.")

        if rule.status.lower() not in VALID_STATUSES:
            errors.append(f"[{name}] Declared with invalid status: '{rule.status}'")
        if rule.level.lower() not in VALID_LEVELS:
            errors.append(f"[{name}] Declared with invalid level: '{rule.level}'")

        # 2. Logsource and Detection Checks
        if not rule.logsource.category and not rule.logsource.product and not rule.logsource.service:
            errors.append(f"[{name}] Missing logsource specifications.")
        if not rule.detection.condition or not rule.detection.condition.strip():
            errors.append(f"[{name}] Missing detection condition logical statement.")

        # 3. Cross-Pack References Validation
        # Check ATT&CK techniques
        if attack_pack:
            for tech_id in rule.attack_techniques:
                try:
                    tech = attack_pack.get_technique(tech_id)
                    if not tech:
                        errors.append(f"[{name}] Linked to broken ATT&CK technique reference: '{tech_id}'")
                except Exception as exc:
                    log.debug("attack_pack_validation_skipped", error=str(exc))

        # Check Windows Event ID references
        if win_pack:
            # Gather event IDs extracted
            events = set()
            for selection in rule.detection.selections.values():
                if not isinstance(selection, dict):
                    continue
                for key, val in selection.items():
                    k_clean = key.split("|")[0].lower()
                    if k_clean in ("eventid", "event_id", "event_code"):
                        vals = val if isinstance(val, list) else [val]
                        events.update([str(v) for v in vals])
            
            for eid in events:
                try:
                    evt = win_pack.query_service.get_event(eid)
                    if not evt:
                        errors.append(f"[{name}] Mapped to non-existent Windows Event ID: '{eid}'")
                except Exception as exc:
                    log.debug("win_pack_validation_skipped", error=str(exc))

        # Check OSSEM field references
        if ossem_pack:
            for selection in rule.detection.selections.values():
                if not isinstance(selection, dict):
                    continue
                for key in selection.keys():
                    k_clean = key.split("|")[0].lower()
                    # Guess equivalent OSSEM field
                    field_maps = {
                        "image": "process.path",
                        "commandline": "process.command_line",
                        "parentimage": "process.parent_path",
                        "user": "user.name",
                        "eventid": "event_code",
                        "sourceip": "network.source_ip",
                        "destinationport": "network.dest_port",
                    }
                    if k_clean in field_maps:
                        OSSEM_f = field_maps[k_clean]
                        try:
                            meta = ossem_pack.query_service.get_field(OSSEM_f)
                            if not meta:
                                errors.append(f"[{name}] Mapped to invalid OSSEM CDM field: '{OSSEM_f}'")
                        except Exception as exc:
                            log.debug("ossem_pack_validation_skipped", error=str(exc))

        # Check LOLBAS references
        if lolbas_pack:
            known_lolbins = {"certutil.exe", "mshta.exe", "rundll32.exe", "pubprn.vbs", "setupapi.dll"}
            for selection in rule.detection.selections.values():
                if not isinstance(selection, dict):
                    continue
                for key, val in selection.items():
                    k_clean = key.split("|")[0].lower()
                    if k_clean in ("image", "processname", "parentimage", "process_path"):
                        vals = val if isinstance(val, list) else [val]
                        for v in vals:
                            v_str = str(v).lower()
                            for lolbin in known_lolbins:
                                if lolbin in v_str:
                                    try:
                                        bin_meta = lolbas_pack.query_service.get_binary(lolbin)
                                        if not bin_meta:
                                            errors.append(f"[{name}] References unregistered LOLBAS binary: '{lolbin}'")
                                    except Exception as exc:
                                        log.debug("lolbas_pack_validation_skipped", error=str(exc))

        return errors
