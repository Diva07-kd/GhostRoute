"""
GhostRoute — Rule Verification Validator Wrapper
"""

from __future__ import annotations

from typing import List
from .models import DetectionBundle
from .object_registry import DetectionObjectRegistry
from .integrity_auditor import DetectionIntegrityAuditor


class DetectionValidator:
    """
    Standard platform verification wrappers.
    """

    def __init__(self, registry: DetectionObjectRegistry):
        self.registry = registry
        self.auditor = DetectionIntegrityAuditor(registry)

    def validate_bundle_integrity(self, bundle: DetectionBundle) -> List[str]:
        return self.auditor.audit_integrity(bundle)
