"""
GhostRoute — MITRE ATT&CK Taxonomy Validation Engine
"""

from __future__ import annotations

from typing import List, Set


class TaxonomyEngine:
    """
    Validates platforms, tactics, and permissions against the standard ATT&CK enterprise taxonomy.
    """

    VALID_PLATFORMS: Set[str] = {
        "windows", "macos", "linux", "cloud", "aws", "gcp", "azure", 
        "saas", "office365", "google-workspace", "network", "containers"
    }

    VALID_TACTICS: Set[str] = {
        "reconnaissance", "resource-development", "initial-access", "execution",
        "persistence", "privilege-escalation", "defense-evasion", "credential-access",
        "discovery", "lateral-movement", "collection", "command-and-control",
        "exfiltration", "impact"
    }

    VALID_PERMISSIONS: Set[str] = {
        "user", "administrator", "system", "root", "guest", "domain-admin"
    }

    def is_valid_platform(self, platform: str) -> bool:
        return platform.lower() in self.VALID_PLATFORMS

    def is_valid_tactic(self, tactic: str) -> bool:
        # Standardize shortnames
        clean = tactic.lower().replace(" ", "-")
        return clean in self.VALID_TACTICS

    def filter_techniques_by_platform(self, techniques: List[Any], platform: str) -> List[Any]:
        res = []
        platform_lower = platform.lower()
        for t in techniques:
            if any(p.lower() == platform_lower for p in t.platforms):
                res.append(t)
        return res
