"""
GhostRoute — Kill Chain Mapper
=================================
Maps arbitrary tactical categories to the standard 11-stage Kill Chain progression.
"""

from __future__ import annotations

from typing import List


class KillChainMapper:
    """
    Standard order map for assessing attacker kill chain timeline progressions.
    """

    STAGES_ORDER = [
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Exfiltration",
        "Impact",
    ]

    def get_stage_order(self, stage_name: str) -> int:
        """Get the integer hierarchy index of a stage (returns -1 if unknown)."""
        name = stage_name.strip()
        # Find case-insensitive match
        for idx, stage in enumerate(self.STAGES_ORDER):
            if stage.lower() == name.lower():
                return idx
        return -1

    def is_progression_ordered(self, stages: List[str]) -> bool:
        """
        Check if the stages follow a forward-moving chronological order.
        Minor variations are allowed, but large jumps backward are flagged.
        """
        orders = [self.get_stage_order(s) for s in stages]
        orders = [o for o in orders if o != -1]
        if len(orders) <= 1:
            return True

        # Check for backward progression leaps (e.g. going from Lateral Movement back to Initial Access)
        max_idx = orders[0]
        backward_leaps = 0
        for o in orders[1:]:
            if o < max_idx - 2:  # Allow minor overlaps but flag major backward leaps
                backward_leaps += 1
            max_idx = max(max_idx, o)

        return backward_leaps == 0
