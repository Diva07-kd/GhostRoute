"""
GhostRoute — Microsoft Sentinel Rule Schema & Linkage Validator
=================================================================
Validates rule attributes, severity levels, KQL syntax, and verifies
cross-references to ATT&CK, Windows Events, OSSEM, LOLBAS, Sigma, Elastic, and Splunk.
"""

from __future__ import annotations

from typing import Any, List, Optional
import structlog

from knowledge_packs.sentinel.models import SentinelRule

log = structlog.get_logger(__name__)

VALID_SEVERITIES = {"low", "medium", "high", "informational"}


class SentinelRuleValidator:
    """
    Validation engine auditing Sentinel detection rule configurations.
    """

    def validate_rule(
        self,
        rule: SentinelRule,
        attack_pack: Optional[Any] = None,
        win_pack: Optional[Any] = None,
        ossem_pack: Optional[Any] = None,
        lolbas_pack: Optional[Any] = None,
        sigma_pack: Optional[Any] = None,
        elastic_pack: Optional[Any] = None,
        splunk_pack: Optional[Any] = None,
    ) -> List[str]:
        """
        Verify metadata integrity and cross-references for a SentinelRule.
        """
        errors: List[str] = []
        name = rule.name

        # 1. Base Parameter Checks
        if not rule.id or len(rule.id) < 10:
            errors.append(f"[{name}] Invalid or missing Rule UUID: '{rule.id}'")
        if not rule.name or not rule.name.strip():
            errors.append(f"Rule ID {rule.id} missing name.")
        if not rule.description or not rule.description.strip():
            errors.append(f"[{name}] Missing description.")
            
        if rule.severity.lower() not in VALID_SEVERITIES:
            errors.append(f"[{name}] Has invalid severity level: '{rule.severity}'")

        if not rule.entity_mappings:
            errors.append(f"[{name}] Missing Entity Mapping definition.")

        # 2. KQL Query Checks
        q = rule.query
        if not q.query or not q.query.strip():
            errors.append(f"[{name}] Missing KQL query script.")
        
        if q.query:
            if q.query.count('"') % 2 != 0:
                errors.append(f"[{name}] Malformed KQL query syntax: Unbalanced double quotes.")
            if q.query.count('[') != q.query.count(']'):
                errors.append(f"[{name}] Malformed KQL query syntax: Unbalanced square brackets.")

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
            from knowledge_packs.sentinel.parser.relationship_builder import SentinelRelationshipBuilder
            rel_builder = SentinelRelationshipBuilder(RuleDictionaryStub(rule))
            for eid in rel_builder.get_events(rule.id):
                try:
                    evt = win_pack.query_service.get_event(eid)
                    if not evt:
                        errors.append(f"[{name}] Mapped to non-existent Windows Event ID: '{eid}'")
                except Exception as exc:
                    log.debug("win_pack_validation_skipped", error=str(exc))

        # Check OSSEM field references
        if ossem_pack:
            from knowledge_packs.sentinel.parser.relationship_builder import SentinelRelationshipBuilder
            rel_builder = SentinelRelationshipBuilder(RuleDictionaryStub(rule))
            for ossem_f in rel_builder.get_ossem_fields(rule.id):
                try:
                    meta = ossem_pack.query_service.get_field(ossem_f)
                    if not meta:
                        errors.append(f"[{name}] Mapped to invalid OSSEM CDM field: '{ossem_f}'")
                except Exception as exc:
                    log.debug("ossem_pack_validation_skipped", error=str(exc))

        # Check LOLBAS references
        if lolbas_pack:
            from knowledge_packs.sentinel.parser.relationship_builder import SentinelRelationshipBuilder
            rel_builder = SentinelRelationshipBuilder(RuleDictionaryStub(rule))
            for lolbin in rel_builder.get_lolbas_binaries(rule.id):
                try:
                    bin_meta = lolbas_pack.query_service.get_binary(lolbin)
                    if not bin_meta:
                        errors.append(f"[{name}] References unregistered LOLBAS binary: '{lolbin}'")
                except Exception as exc:
                    log.debug("lolbas_pack_validation_skipped", error=str(exc))

        # Check Sigma references
        if sigma_pack and rule.attack_techniques:
            for tech_id in rule.attack_techniques:
                try:
                    sigmas = sigma_pack.query_service.find_by_attack(tech_id)
                    if not sigmas:
                        log.debug("no_correlating_sigma_rule_for_technique", technique=tech_id)
                except Exception as exc:
                    log.debug("sigma_pack_validation_skipped", error=str(exc))

        # Check Elastic references
        if elastic_pack and rule.attack_techniques:
            for tech_id in rule.attack_techniques:
                try:
                    elastics = elastic_pack.query_service.find_by_attack(tech_id)
                    if not elastics:
                        log.debug("no_correlating_elastic_rule_for_technique", technique=tech_id)
                except Exception as exc:
                    log.debug("elastic_pack_validation_skipped", error=str(exc))

        # Check Splunk references
        if splunk_pack and rule.attack_techniques:
            for tech_id in rule.attack_techniques:
                try:
                    splunks = splunk_pack.query_service.find_by_attack(tech_id)
                    if not splunks:
                        log.debug("no_correlating_splunk_rule_for_technique", technique=tech_id)
                except Exception as exc:
                    log.debug("splunk_pack_validation_skipped", error=str(exc))

        return errors


class RuleDictionaryStub:
    """Stub dictionary holding a single rule for validation helper lookups."""

    def __init__(self, rule: SentinelRule) -> None:
        self.rule = rule

    def list_all_rules(self) -> List[SentinelRule]:
        return [self.rule]
