"""
GhostRoute — Severity Normalizer
"""

from __future__ import annotations

from typing import Dict, Any


class SeverityNormalizer:
    """
    Normalizes severity descriptions across rules to standard low/medium/high/critical/informational tiers.
    """

    def normalize(self, severity: str) -> str:
        s_clean = str(severity).strip().lower()
        if s_clean in ["critical", "high", "medium", "low", "informational"]:
            return s_clean
        
        if s_clean in ["info", "verbose", "debug"]:
            return "informational"
        if s_clean in ["warn", "warning", "medium-high"]:
            return "high"
        if s_clean in ["error", "fatal", "severe"]:
            return "critical"
            
        return "medium"
