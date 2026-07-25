"""
GhostRoute — MITRE ATT&CK Validators Utility
"""

from __future__ import annotations

from typing import List
from .models import AttackBundle
from .object_registry import ObjectRegistry
from .integrity_auditor import ATTACKIntegrityAuditor


class PlatformValidator:
    """
    Standard platform verification wrappers.
    """

    def __init__(self, registry: ObjectRegistry):
        self.registry = registry
        self.auditor = ATTACKIntegrityAuditor(registry)

    def validate_bundle_integrity(self, bundle: AttackBundle) -> List[str]:
        """
        Wrapper calling the primary integrity auditor logic.
        """
        return self.auditor.audit_integrity(bundle)
