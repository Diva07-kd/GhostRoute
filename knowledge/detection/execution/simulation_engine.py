"""
GhostRoute — Rule Simulation Engine
"""

from __future__ import annotations

import re
from typing import List, Dict, Any
from ..models import CanonicalRule


class RuleSimulationEngine:
    """
    Simulates detection rule matching logic over test telemetry events.
    """

    def simulate_rule(self, rule: CanonicalRule, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Simulates if rule triggers on the provided list of events.
        """
        triggered_events = []
        logic = rule.detection_logic.lower()

        # Extract search strings/keywords from detection logic
        # Look for quoted strings first, e.g. 'winrs.exe'
        terms = re.findall(r"['\"]([^'\"]+)['\"]", logic)
        if not terms:
            # Fall back to word tokens
            terms = re.findall(r"\b[a-zA-Z0-9_\-\.]+\b", logic)

        # Filter out common syntax keywords
        ignore_terms = {
            "selection", "condition", "contains", "process_name", 
            "command_line", "query", "search", "where", "and", "or",
            "process", "parent", "name", "rule", "severity", "status"
        }
        search_terms = [t.lower() for t in terms if t.lower() not in ignore_terms]

        for ev in events:
            match = False
            for val in ev.values():
                val_str = str(val).lower()
                for term in search_terms:
                    if term and term in val_str:
                        match = True
                        break
                if match:
                    break
                    
            if match:
                triggered_events.append(ev)

        return {
            "rule_id": rule.id,
            "rule_title": rule.title,
            "events_evaluated_count": len(events),
            "triggered_events_count": len(triggered_events),
            "triggered": len(triggered_events) > 0,
            "triggered_events": triggered_events
        }
