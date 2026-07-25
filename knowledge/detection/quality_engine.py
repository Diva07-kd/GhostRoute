"""
GhostRoute — Rule Quality Scoring Engine
"""

from __future__ import annotations

from typing import Dict, Any
from .models import CanonicalRule


class RuleQualityEngine:
    """
    Computes numerical quality score for parsed CanonicalRules.
    """

    def calculate_quality(self, rule: CanonicalRule) -> float:
        score = 100.0
        
        # 1. Metadata completeness
        if not rule.author or rule.author == "Unknown Author":
            score -= 10.0
        if not rule.references:
            score -= 10.0
        if not rule.description or len(rule.description) < 10:
            score -= 10.0
            
        # 2. Tag completeness
        if not rule.mitre_techniques:
            score -= 15.0
        if not rule.mitre_tactics:
            score -= 15.0
            
        # 3. Logic & Testability
        if not rule.detection_logic:
            score -= 20.0
        if not rule.platforms:
            score -= 10.0
            
        # 4. Status penalty
        if rule.status in ["deprecated", "archived"]:
            score -= 15.0
        if rule.status == "experimental":
            score -= 5.0
            
        return max(0.0, score)
