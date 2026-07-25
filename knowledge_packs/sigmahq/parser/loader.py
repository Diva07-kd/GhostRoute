"""
GhostRoute — SigmaHQ Rule Directory Loader
============================================
Recursively scans directories and loads Sigma YAML rules into the central dictionary.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import structlog

from knowledge_packs.sigmahq.models import SigmaRule
from knowledge_packs.sigmahq.parser.rule_dictionary import RuleDictionary
from knowledge_packs.sigmahq.parser.sigma_parser import SigmaRuleParser

log = structlog.get_logger(__name__)


class SigmaRuleLoader:
    """Ingestion loader walking directories and loading Sigma YAML files."""

    def __init__(self, dictionary: RuleDictionary) -> None:
        self.dictionary = dictionary
        self.parser = SigmaRuleParser()

    def load_rule_file(self, file_path: Path) -> Optional[SigmaRule]:
        """Parse and register a single Sigma rule file."""
        if not file_path.exists():
            raise FileNotFoundError(f"Sigma rule file not found: {file_path}")

        try:
            content = file_path.read_text(encoding="utf-8")
            rule = self.parser.parse_yaml(content)
            self.dictionary.register_rule(rule)
            log.info("sigma_rule_loaded", id=rule.id, title=rule.title)
            return rule
        except Exception as exc:
            log.error("failed_to_load_sigma_rule", file=file_path.name, error=str(exc))
            raise

    def load_directory(self, dir_path: Path) -> List[SigmaRule]:
        """Recursively scan and load all .yml or .yaml files inside the directory."""
        loaded_rules = []
        if not dir_path.exists() or not dir_path.is_dir():
            raise NotADirectoryError(f"Target path is not a directory: {dir_path}")

        for path in dir_path.rglob("*"):
            if path.suffix.lower() in (".yml", ".yaml"):
                try:
                    rule = self.load_rule_file(path)
                    if rule:
                        loaded_rules.append(rule)
                except Exception:
                    # Skip bad files but continue scanning others
                    continue
        return loaded_rules
