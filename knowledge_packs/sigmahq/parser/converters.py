"""
GhostRoute — SigmaHQ Rule Selection Converters
================================================
Helper utilities resolving Sigma field modifiers (e.g. image|endswith).
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple


class SigmaSelectionConverter:
    """Helper class analyzing and parsing Sigma field modifiers."""

    def parse_field_modifier(self, field_string: str) -> Tuple[str, List[str]]:
        """
        Split a field string by pipe modifiers.
        Example: 'Image|endswith|contains' -> ('Image', ['endswith', 'contains'])
        """
        if "|" not in field_string:
            return field_string, []
        parts = field_string.split("|")
        return parts[0], parts[1:]
