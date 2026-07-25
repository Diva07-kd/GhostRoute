"""
GhostRoute — Rule Correlation Builder
"""

from __future__ import annotations

from typing import List, Dict
from .models import CanonicalRule


class CorrelationMetadataBuilder:
    """
    Groups rules from different providers that target the same MITRE ATT&CK techniques.
    """

    def build_correlations(self, rules: List[CanonicalRule]) -> Dict[str, List[str]]:
        """
        Groups rules by MITRE technique to map cross-provider equivalents.
        """
        correlations: Dict[str, List[str]] = {}
        for rule in rules:
            for tech in rule.mitre_techniques:
                t_clean = tech.strip().upper()
                if t_clean not in correlations:
                    correlations[t_clean] = []
                correlations[t_clean].append(rule.id)
                
        for rule in rules:
            for tech in rule.mitre_techniques:
                t_clean = tech.strip().upper()
                rule.correlation_id = f"corr-{t_clean.lower()}"
                
        return correlations
