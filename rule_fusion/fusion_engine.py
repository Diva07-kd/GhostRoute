"""
GhostRoute — Multi-Engine Semantic Rule Fusion Engine
======================================================
Discovers, normalizes, correlates, and fuses rules across
Sigma, Elastic, Splunk, and Microsoft Sentinel rule ecosystems.
"""

from __future__ import annotations

import structlog
from typing import Any, Dict, List, Optional

from rule_fusion.models import CanonicalDetection
from rule_fusion.canonical_detection_builder import CanonicalDetectionBuilder
from rule_fusion.confidence_engine import ConfidenceEngine

log = structlog.get_logger(__name__)


class SemanticFusionEngine:
    """
    Core orchestrator finding equivalent detection signatures across vendors.
    """

    def __init__(self) -> None:
        self.builder = CanonicalDetectionBuilder()
        self.confidence_engine = ConfidenceEngine()
        self.canonical_detections: Dict[str, CanonicalDetection] = {}

    def fuse_rules(
        self,
        sigma_pack: Optional[Any] = None,
        elastic_pack: Optional[Any] = None,
        splunk_pack: Optional[Any] = None,
        sentinel_pack: Optional[Any] = None,
    ) -> List[CanonicalDetection]:
        """
        Gathers rules from all active packs and merges semantically equivalent ones.
        """
        # 1. Normalize all available rules into simple dictionaries for correlation
        normalized_rules: List[Dict[str, Any]] = []

        # Ingest Sigma
        if sigma_pack:
            for rule in sigma_pack.dictionary.list_all_rules():
                # Extract event codes & lolbins from relationship builder
                events = sigma_pack.relationships.get_events(rule.id)
                lolbins = sigma_pack.relationships.get_lolbas_binaries(rule.id)
                ossem_f = sigma_pack.relationships.get_ossem_fields(rule.id)
                normalized_rules.append({
                    "vendor": "sigma",
                    "id": rule.id,
                    "name": rule.title,
                    "description": rule.description,
                    "severity": rule.level,
                    "confidence": 60.0,
                    "attack_techniques": rule.attack_techniques,
                    "attack_tactics": rule.attack_tactics,
                    "entities": ["Host", "Process"],
                    "log_sources": [f"{rule.logsource.get('product', '')}/{rule.logsource.get('service', '')}"],
                    "event_ids": events,
                    "ossem_fields": ossem_f,
                    "lolbas_binaries": lolbins,
                    "rule": rule,
                })

        # Ingest Elastic
        if elastic_pack:
            for rule in elastic_pack.dictionary.list_all_rules():
                events = elastic_pack.relationships.get_events(rule.id)
                lolbins = elastic_pack.relationships.get_lolbas_binaries(rule.id)
                ossem_f = elastic_pack.relationships.get_ossem_fields(rule.id)
                normalized_rules.append({
                    "vendor": "elastic",
                    "id": rule.id,
                    "name": rule.name,
                    "description": rule.description,
                    "severity": rule.severity,
                    "confidence": float(rule.risk_score),
                    "attack_techniques": rule.attack_techniques,
                    "attack_tactics": rule.attack_tactics,
                    "entities": ["Host", "Process"],
                    "log_sources": rule.index_patterns,
                    "event_ids": events,
                    "ossem_fields": ossem_f,
                    "lolbas_binaries": lolbins,
                    "rule": rule,
                })

        # Ingest Splunk
        if splunk_pack:
            splunk_rules = splunk_pack.rule_dict.list_all_rules() if hasattr(splunk_pack, "rule_dict") else splunk_pack.dictionary.list_all_rules()
            for rule in splunk_rules:
                events = splunk_pack.relationships.get_events(rule.id)
                lolbins = splunk_pack.relationships.get_lolbas_binaries(rule.id)
                ossem_f = splunk_pack.relationships.get_ossem_fields(rule.id)
                normalized_rules.append({
                    "vendor": "splunk",
                    "id": rule.id,
                    "name": rule.name,
                    "description": rule.description,
                    "severity": rule.severity,
                    "confidence": float(rule.risk.confidence),
                    "attack_techniques": rule.attack_techniques,
                    "attack_tactics": rule.attack_tactics,
                    "entities": ["Endpoint", "Process"],
                    "log_sources": rule.data_models,
                    "event_ids": events,
                    "ossem_fields": ossem_f,
                    "lolbas_binaries": lolbins,
                    "rule": rule,
                })

        # Ingest Microsoft Sentinel
        if sentinel_pack:
            sentinel_rules = sentinel_pack.rule_dict.list_all_rules() if hasattr(sentinel_pack, "rule_dict") else sentinel_pack.dictionary.list_all_rules()
            for rule in sentinel_rules:
                events = sentinel_pack.relationships.get_events(rule.id)
                lolbins = sentinel_pack.relationships.get_lolbas_binaries(rule.id)
                ossem_f = sentinel_pack.relationships.get_ossem_fields(rule.id)
                entities_mapped = [m.entity_type for m in rule.entity_mappings]
                normalized_rules.append({
                    "vendor": "sentinel",
                    "id": rule.id,
                    "name": rule.name,
                    "description": rule.description,
                    "severity": rule.severity,
                    "confidence": 70.0,
                    "attack_techniques": rule.attack_techniques,
                    "attack_tactics": rule.attack_tactics,
                    "entities": entities_mapped,
                    "log_sources": rule.required_connectors,
                    "event_ids": events,
                    "ossem_fields": ossem_f,
                    "lolbas_binaries": lolbins,
                    "rule": rule,
                })

        # 2. Correlate and merge rules sharing structural similarity
        visited = set()
        fused_list: List[CanonicalDetection] = []

        for i, rule_a in enumerate(normalized_rules):
            if i in visited:
                continue

            visited.add(i)
            equivalent_group = [rule_a]

            for j, rule_b in enumerate(normalized_rules):
                if j in visited:
                    continue

                # Calculate Jaccard similarity score on techniques & binaries
                # Match if overlapping LOLBAS binaries or matching ATT&CK techniques
                intersection_techs = set(rule_a["attack_techniques"]).intersection(set(rule_b["attack_techniques"]))
                intersection_lolbas = set(rule_a["lolbas_binaries"]).intersection(set(rule_b["lolbas_binaries"]))

                is_match = False
                if intersection_lolbas:
                    is_match = True
                elif len(intersection_techs) >= 1:
                    is_match = True

                if is_match:
                    visited.add(j)
                    equivalent_group.append(rule_b)

            # Build canonical detection out of the equivalent group
            # Deduce Category & Intent from first rule name
            name = f"Canonical Detection for {rule_a['name']}"
            category = "proxy_execution"
            intent = "detect_lolbin_abuse"
            
            if rule_a["lolbas_binaries"]:
                bin_name = list(rule_a["lolbas_binaries"])[0]
                name = f"Canonical LOLBAS Abuse Detection: {bin_name}"
                category = "lolbas_abuse"
                intent = f"detect_abuse_of_{bin_name.split('.')[0]}"
            elif rule_a["attack_techniques"]:
                tech_id = rule_a["attack_techniques"][0]
                name = f"Canonical ATT&CK Technique Alignment: {tech_id}"
                category = "attack_tactic_alignment"
                intent = f"detect_technique_{tech_id}"

            canonical = self.builder.build_canonical(
                name=name,
                category=category,
                intent=intent,
                rules=equivalent_group,
            )

            self.canonical_detections[canonical.id.lower()] = canonical
            fused_list.append(canonical)

        log.info("rule_fusion_completed", total_fused=len(fused_list), processed_rules=len(normalized_rules))
        return fused_list
