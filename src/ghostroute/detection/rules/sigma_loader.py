"""
GhostRoute — Sigma-subset Rule Loader
=====================================
This module parses a restricted subset of Sigma rules in YAML format.
It supports simple field matching, basic string modifiers (|contains,
|startswith, |endswith), and simple binary conditions (and/or).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from ghostroute.schema.canonical_event import CanonicalEvent


class SigmaRule(BaseModel):
    """
    Representation of a parsed Sigma-subset rule.
    """

    rule_id: str
    title: str
    description: str | None = None
    level: str = "medium"
    tags: list[str] = Field(default_factory=list)
    selections: dict[str, dict[str, Any]] = Field(default_factory=dict)
    condition: str
    extra: dict[str, Any] = Field(default_factory=dict)

    @property
    def attack_technique(self) -> str | None:
        """
        Extract the MITRE ATT&CK technique code from the rule tags.
        Looks for a tag matching 'attack.tXXXX' or 'attack.tXXXX.XXX'
        and returns the uppercase technique identifier (e.g. 'T1021.002').
        """
        for tag in self.tags:
            tag_lower = tag.lower()
            if tag_lower.startswith("attack.t"):
                # Extract the code after 'attack.' and uppercase it
                code = tag[len("attack.") :]
                return code.upper()
        return None

    def evaluate(self, event: CanonicalEvent) -> bool:
        """
        Evaluate this rule against a CanonicalEvent.

        Returns True if the event matches the detection criteria.
        """
        # 1. Evaluate individual selections
        selection_results: dict[str, bool] = {}
        for sel_name, sel_dict in self.selections.items():
            selection_results[sel_name] = self._evaluate_selection(sel_dict, event)

        # 2. Evaluate condition
        cond_str = self.condition.strip()
        tokens = cond_str.split()

        if len(tokens) == 1:
            # Single selection (e.g. "selection")
            sel_name = tokens[0]
            return selection_results.get(sel_name, False)

        elif len(tokens) == 3:
            # Binary expression (e.g. "selection1 and selection2" or "selection1 or selection2")
            left, op, right = tokens
            left_val = selection_results.get(left, False)
            right_val = selection_results.get(right, False)

            op_lower = op.lower()
            if op_lower == "and":
                return left_val and right_val
            elif op_lower == "or":
                return left_val or right_val
            else:
                raise ValueError(f"Unsupported condition operator: {op!r} in rule {self.rule_id}")

        else:
            raise ValueError(
                f"Unsupported condition structure: {cond_str!r} in rule {self.rule_id}. "
                "Only single selections or simple 'and'/'or' expressions are supported."
            )

    def _evaluate_selection(self, selection: dict[str, Any], event: CanonicalEvent) -> bool:
        """
        Evaluate a single selection block against the CanonicalEvent.
        """
        for field_key, expected_val in selection.items():
            # Parse modifier if present (e.g. 'process_name|endswith')
            if "|" in field_key:
                field_name, modifier = field_key.split("|", 1)
            else:
                field_name = field_key
                modifier = None

            # Retrieve value from event (support canonical fields and extra)
            actual_val = getattr(event, field_name, None)
            if actual_val is None:
                # Fallback to checking extra dictionary
                actual_val = event.extra.get(field_name)

            if actual_val is None:
                # Field doesn't exist or is null — comparison must fail
                return False

            # Normalise actual value to string for string-specific modifiers
            actual_str = str(actual_val)

            # Determine match based on expected_val type (could be string or list of options)
            expected_list = expected_val if isinstance(expected_val, list) else [expected_val]

            match_found = False
            for exp in expected_list:
                exp_str = str(exp)
                if modifier == "contains":
                    if exp_str.lower() in actual_str.lower():
                        match_found = True
                        break
                elif modifier == "startswith":
                    if actual_str.lower().startswith(exp_str.lower()):
                        match_found = True
                        break
                elif modifier == "endswith":
                    if actual_str.lower().endswith(exp_str.lower()):
                        match_found = True
                        break
                elif modifier is None:
                    # Exact case-insensitive match for strings
                    if actual_str.lower() == exp_str.lower():
                        match_found = True
                        break
                else:
                    raise ValueError(
                        f"Unsupported Sigma modifier: {modifier!r} in rule {self.rule_id}"
                    )

            # All fields in a selection block must match (AND behavior within selection)
            if not match_found:
                return False

        return True


def load_sigma_rule(file_path: Path) -> SigmaRule:
    """
    Parse a single Sigma-subset YAML file into a SigmaRule object.
    """
    with open(file_path, encoding="utf-8") as f:
        rule_data = yaml.safe_load(f)

    rule_id = str(rule_data.get("id") or "")
    title = str(rule_data.get("title") or "")
    description = rule_data.get("description")
    level = str(rule_data.get("level") or "medium")
    tags = list(rule_data.get("tags") or [])

    detection = rule_data.get("detection") or {}
    condition = str(detection.get("condition") or "")

    # Selections are all keys in detection block except 'condition'
    selections = {k: v for k, v in detection.items() if k != "condition"}
    extra = dict(rule_data.get("extra") or {})

    return SigmaRule(
        rule_id=rule_id,
        title=title,
        description=description,
        level=level,
        tags=tags,
        selections=selections,
        condition=condition,
        extra=extra,
    )
