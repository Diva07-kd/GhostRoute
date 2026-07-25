"""
GhostRoute — Splunk Rule Schema & Linkage Validator
=====================================================
Validates rule attributes, severity/risk scores, SPL query syntax,
and verifies cross-references to ATT&CK, Windows Events, OSSEM, LOLBAS, Sigma, and Elastic.
"""

from __future__ import annotations

from typing import Any, List, Optional
import structlog

from knowledge_packs.splunk.models import SplunkRule

log = structlog.get_logger(__name__)

VALID_SEVERITIES = {"low", "medium", "high", "critical"}


class SplunkRuleValidator:
    """
    Validation engine auditing Splunk detection rule configurations.
    """

    def validate_rule(
        self,
        rule: SplunkRule,
        attack_pack: Optional[Any] = None,
        win_pack: Optional[Any] = None,
        ossem_pack: Optional[Any] = None,
        lolbas_pack: Optional[Any] = None,
        sigma_pack: Optional[Any] = None,
        elastic_pack: Optional[Any] = None,
    ) -> List[str]:
        """
        Verify metadata integrity and cross-references for a SplunkRule.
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
        
        # Risk score calculation check
        if rule.risk.risk_score < 0 or rule.risk.risk_score > 100:
            errors.append(f"[{name}] Has invalid risk score value: {rule.risk.risk_score} (Must be 0-100)")
            
        if rule.severity.lower() not in VALID_SEVERITIES:
            errors.append(f"[{name}] Has invalid severity level: '{rule.severity}'")

        if not rule.stories:
            errors.append(f"[{name}] Missing Analytic Story mapping.")

        # 2. SPL Search Checks
        q = rule.search
        if not q.query or not q.query.strip():
            errors.append(f"[{name}] Missing SPL search query.")
        
        # Basic check for unbalanced quotes or brackets in SPL
        if q.query:
            if q.query.count('"') % 2 != 0:
                errors.append(f"[{name}] Malformed SPL query syntax: Unbalanced double quotes.")
            if q.query.count('[') != q.query.count(']'):
                errors.append(f"[{name}] Malformed SPL query syntax: Unbalanced square brackets.")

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
            from knowledge_packs.splunk.parser.relationship_builder import SplunkRelationshipBuilder
            rel_builder = SplunkRelationshipBuilder(RuleDictionaryStub(rule))
            for eid in rel_builder.get_events(rule.id):
                try:
                    evt = win_pack.query_service.get_event(eid)
                    if not evt:
                        errors.append(f"[{name}] Mapped to non-existent Windows Event ID: '{eid}'")
                except Exception as exc:
                    log.debug("win_pack_validation_skipped", error=str(exc))

        # Check OSSEM field references
        if ossem_pack:
            from knowledge_packs.splunk.parser.relationship_builder import SplunkRelationshipBuilder
            rel_builder = SplunkRelationshipBuilder(RuleDictionaryStub(rule))
            for ossem_f in rel_builder.get_ossem_fields(rule.id):
                try:
                    meta = ossem_pack.query_service.get_field(ossem_f)
                    if not meta:
                        errors.append(f"[{name}] Mapped to invalid OSSEM CDM field: '{ossem_f}'")
                except Exception as exc:
                    log.debug("ossem_pack_validation_skipped", error=str(exc))

        # Check LOLBAS references
        if lolbas_pack:
            from knowledge_packs.splunk.parser.relationship_builder import SplunkRelationshipBuilder
            rel_builder = SplunkRelationshipBuilder(RuleDictionaryStub(rule))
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

        return errors


class RuleDictionaryStub:
    """Stub dictionary holding a single rule for validation helper lookups."""

    def __init__(self, rule: SplunkRule) -> None:
        self.rule = rule

    def list_all_rules(self) -> List[SplunkRule]:
        return [self.rule]
