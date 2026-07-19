"""
GhostRoute — Sigma-subset Rule Engine
=====================================
The `RuleEngine` loads a directory of Sigma-subset rule files and
evaluates `CanonicalEvent` streams against them, producing `RuleMatch` results.
"""

from __future__ import annotations

from pathlib import Path

import structlog

from ghostroute.detection.rules.sigma_loader import SigmaRule, load_sigma_rule
from ghostroute.detection.schema import RuleMatch
from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)


class RuleEngine:
    """
    Manages and evaluates a set of Sigma-subset rules.
    """

    def __init__(self) -> None:
        self.rules: list[SigmaRule] = []

    def load_rules(self, rules_dir: Path) -> None:
        """
        Load all Sigma rules from the specified directory.
        Loads '.yml' and '.yaml' files.
        """
        if not rules_dir.exists():
            log.warning("rules_directory_not_found", path=str(rules_dir))
            return

        rule_files = list(rules_dir.glob("*.yml")) + list(rules_dir.glob("*.yaml"))
        log.info("loading_sigma_rules", count=len(rule_files), directory=str(rules_dir))

        for file_path in rule_files:
            try:
                rule = load_sigma_rule(file_path)
                self.rules.append(rule)
                log.debug("sigma_rule_loaded", rule_id=rule.rule_id, title=rule.title)
            except Exception as exc:
                log.error("sigma_rule_load_failed", path=str(file_path), error=str(exc))

        log.info("sigma_rules_load_completed", loaded_count=len(self.rules))

    def evaluate(self, event: CanonicalEvent) -> list[RuleMatch]:
        """
        Evaluate a single CanonicalEvent against all loaded rules.

        Returns a list of RuleMatch objects for rules that triggered.
        """
        matches: list[RuleMatch] = []
        for rule in self.rules:
            try:
                if rule.evaluate(event):
                    match = RuleMatch(
                        rule_id=rule.rule_id,
                        rule_title=rule.title,
                        attack_technique=rule.attack_technique,
                        event_id=event.event_id,
                    )
                    matches.append(match)
                    log.debug("rule_matched", rule_id=rule.rule_id, event_id=event.event_id)
            except Exception as exc:
                log.error(
                    "rule_evaluation_failed",
                    rule_id=rule.rule_id,
                    event_id=event.event_id,
                    error=str(exc),
                )
        return matches
