"""
GhostRoute — Canonical Detection Builder
==========================================
Constructs unified, immutable CanonicalDetection models from correlated vendor rules.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List

from rule_fusion.models import CanonicalDetection, DetectionSource, TelemetryProfile
from rule_fusion.conflict_resolver import ConflictResolver
from rule_fusion.confidence_engine import ConfidenceEngine


class CanonicalDetectionBuilder:
    """
    Builder unifying metadata parameters and producing CanonicalDetection objects.
    """

    def __init__(self) -> None:
        self.resolver = ConflictResolver()
        self.confidence_engine = ConfidenceEngine()

    def build_canonical(
        self,
        name: str,
        category: str,
        intent: str,
        rules: List[Dict[str, Any]],
    ) -> CanonicalDetection:
        """
        Merge list of rule dictionaries (from Sigma, Elastic, Splunk, Sentinel) into a single CanonicalDetection.
        """
        if not rules:
            raise ValueError("Cannot build CanonicalDetection with zero source rules.")

        # Aggregate parameters
        severities = []
        descriptions = []
        attack_techs = set()
        attack_tactics = set()
        entities = set()
        sources: List[DetectionSource] = []

        log_sources = set()
        event_ids = set()
        ossem_fields = set()
        lolbas_binaries = set()

        for item in rules:
            vendor = item["vendor"]
            rule_obj = item["rule"]

            # Severities
            severities.append(item.get("severity", "medium"))
            descriptions.append(item.get("description", ""))

            # Sources mapping
            sources.append(DetectionSource(
                vendor=vendor,
                rule_id=str(item.get("id")),
                rule_name=str(item.get("name")),
                severity=str(item.get("severity", "medium")),
                confidence=float(item.get("confidence", 50.0)),
            ))

            # ATT&CK
            attack_techs.update(item.get("attack_techniques", []))
            attack_tactics.update(item.get("attack_tactics", []))

            # Entities
            entities.update(item.get("entities", []))

            # Telemetry profile details
            log_sources.update(item.get("log_sources", []))
            event_ids.update(item.get("event_ids", []))
            ossem_fields.update(item.get("ossem_fields", []))
            lolbas_binaries.update(item.get("lolbas_binaries", []))

        # Conflict resolution
        resolved_sev = self.resolver.resolve_severity(severities)
        resolved_desc = " | ".join(sorted(list(set(descriptions))))

        # Build telemetry profile
        telem = TelemetryProfile(
            sources=sorted(list(log_sources)),
            event_ids=sorted(list(event_ids)),
            ossem_fields=sorted(list(ossem_fields)),
            lolbas_binaries=sorted(list(lolbas_binaries)),
        )

        # Confidence calculation
        # Compare first rule to second if multiple, or self correlation
        rule1 = rules[0]
        rule2 = rules[1] if len(rules) > 1 else rules[0]

        conf = self.confidence_engine.calculate_score(
            techs_a=rule1.get("attack_techniques", []), techs_b=rule2.get("attack_techniques", []),
            events_a=rule1.get("event_ids", []), events_b=rule2.get("event_ids", []),
            fields_a=rule1.get("ossem_fields", []), fields_b=rule2.get("ossem_fields", []),
            entities_a=rule1.get("entities", []), entities_b=rule2.get("entities", []),
            lolbas_a=rule1.get("lolbas_binaries", []), lolbas_b=rule2.get("lolbas_binaries", []),
            behavior_a=category, behavior_b=category,
        )

        # Generate stable UUID from name string
        uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, name))

        return CanonicalDetection(
            id=uid,
            name=name,
            description=resolved_desc,
            behavior_category=category,
            detection_intent=intent,
            attack_techniques=sorted(list(attack_techs)),
            attack_tactics=sorted(list(attack_tactics)),
            entities=sorted(list(entities)),
            telemetry=telem,
            sources=sources,
            severity=resolved_sev,
            confidence=conf,
        )
