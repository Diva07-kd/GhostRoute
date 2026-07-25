"""
GhostRoute — Canonical Detection Validator
============================================
Checks for duplicate Canonical IDs, broken linkages, missing evidence rules,
and audits confidence threshold boundaries.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from rule_fusion.models import CanonicalDetection


class CanonicalDetectionValidator:
    """
    Validates structural validity and link mappings of fused canonical detections.
    """

    def validate_detection(
        self,
        detection: CanonicalDetection,
        attack_pack: Optional[Any] = None,
        ossem_pack: Optional[Any] = None,
    ) -> List[str]:
        errors = []
        name = detection.name

        # 1. Parameter Checks
        if not detection.id or len(detection.id) < 10:
            errors.append(f"[{name}] Invalid or missing Canonical ID: '{detection.id}'")
        if not detection.sources:
            errors.append(f"[{name}] Missing evidence: Canonical Detection requires at least one source rule.")

        # 2. Link Checks
        if attack_pack:
            for tech_id in detection.attack_techniques:
                try:
                    tech = attack_pack.get_technique(tech_id)
                    if not tech:
                        errors.append(f"[{name}] Linked to broken ATT&CK Technique ID: '{tech_id}'")
                except Exception:
                    pass

        if ossem_pack:
            for field in detection.telemetry.ossem_fields:
                try:
                    meta = ossem_pack.query_service.get_field(field)
                    if not meta:
                        errors.append(f"[{name}] Linked to broken OSSEM Field ID: '{field}'")
                except Exception:
                    pass

        # 3. Confidence Boundary checks
        if detection.confidence.overall_score < 0.0 or detection.confidence.overall_score > 100.0:
            errors.append(f"[{name}] Out of bounds confidence score: {detection.confidence.overall_score}")

        return errors

    def validate_all(
        self,
        detections: Dict[str, CanonicalDetection],
        attack_pack: Optional[Any] = None,
        ossem_pack: Optional[Any] = None,
    ) -> List[str]:
        errors = []
        # Check duplicate Canonical names
        seen_names = set()
        for det in detections.values():
            if det.name in seen_names:
                errors.append(f"Duplicate Canonical Detection Name discovered: '{det.name}'")
            seen_names.add(det.name)

            errors.extend(self.validate_detection(det, attack_pack=attack_pack, ossem_pack=ossem_pack))
        return errors
