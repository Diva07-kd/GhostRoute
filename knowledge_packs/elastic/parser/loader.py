"""
GhostRoute — Elastic Rule Directory Loader
=============================================
Recursively scans directories and loads Elastic YAML/TOML detection rules.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import tomllib
import yaml
import structlog

from knowledge_packs.elastic.models import ElasticRule
from knowledge_packs.elastic.parser.rule_dictionary import RuleDictionary
from knowledge_packs.elastic.parser.rule_parser import ElasticRuleParser

log = structlog.get_logger(__name__)


class ElasticRuleLoader:
    """Ingestion loader walking directories and loading Elastic rules."""

    def __init__(self, dictionary: RuleDictionary) -> None:
        self.dictionary = dictionary
        self.parser = ElasticRuleParser()

    def load_rule_file(self, file_path: Path) -> Optional[ElasticRule]:
        """Parse and register a single Elastic rule file (supports JSON, TOML, YAML)."""
        if not file_path.exists():
            raise FileNotFoundError(f"Elastic rule file not found: {file_path}")

        try:
            content = file_path.read_text(encoding="utf-8")
            suffix = file_path.suffix.lower()

            if suffix == ".json":
                data = json.loads(content)
            elif suffix in (".toml", ".tml"):
                data = tomllib.loads(content)
            else:
                data = yaml.safe_load(content)

            rule = self.parser.parse_rule(data)
            self.dictionary.register_rule(rule)
            log.info("elastic_rule_loaded", id=rule.id, name=rule.name)
            return rule
        except Exception as exc:
            log.error("failed_to_load_elastic_rule", file=file_path.name, error=str(exc))
            raise

    def load_directory(self, dir_path: Path) -> List[ElasticRule]:
        """Recursively scan and load all rules inside the directory."""
        loaded_rules = []
        if not dir_path.exists() or not dir_path.is_dir():
            raise NotADirectoryError(f"Target path is not a directory: {dir_path}")

        for path in dir_path.rglob("*"):
            if path.suffix.lower() in (".yml", ".yaml", ".json", ".toml"):
                try:
                    rule = self.load_rule_file(path)
                    if rule:
                        loaded_rules.append(rule)
                except Exception:
                    continue
        return loaded_rules
