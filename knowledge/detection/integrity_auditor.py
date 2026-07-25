"""
GhostRoute — Rule Integrity Auditor
"""

from __future__ import annotations

from typing import List, Dict, Set
from .models import DetectionBundle, CanonicalRule
from .object_registry import DetectionObjectRegistry


class DetectionIntegrityAuditor:
    """
    Performs integrity audits on compiled DetectionBundle objects.
    """

    def __init__(self, registry: DetectionObjectRegistry):
        self.registry = registry

    def audit_integrity(self, bundle: DetectionBundle) -> List[str]:
        errors = []
        seen_ids = set()

        for rid, rule in bundle.rules.items():
            if rule.id in seen_ids:
                errors.append(f"Rule {rule.id} has duplicate rule ID reference.")
            seen_ids.add(rule.id)

            if not rule.title:
                errors.append(f"Rule {rule.id} is missing a title.")
            if not rule.description:
                errors.append(f"Rule {rule.id} is missing a description.")

            for tech in rule.mitre_techniques:
                import re
                if not re.match(r"^T\d{4}(?:\.\d{3})?$", tech.upper()):
                    errors.append(f"Rule {rule.id} has invalid MITRE technique ID format: {tech}.")

            if not rule.references:
                errors.append(f"Rule {rule.id} is missing external references.")

        return errors
