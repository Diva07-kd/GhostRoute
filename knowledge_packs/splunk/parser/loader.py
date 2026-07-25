"""
GhostRoute — Splunk Rule & Story Ingestion Loader
===================================================
Recursively scans directories and loads Splunk YAML detection rules and Analytic Stories.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml
import structlog

from knowledge_packs.splunk.models import SplunkRule, SplunkStory
from knowledge_packs.splunk.parser.rule_dictionary import RuleDictionary
from knowledge_packs.splunk.parser.story_dictionary import StoryDictionary
from knowledge_packs.splunk.parser.rule_parser import SplunkRuleParser
from knowledge_packs.splunk.parser.story_parser import SplunkStoryParser

log = structlog.get_logger(__name__)


class SplunkRuleLoader:
    """Ingestion loader walking directories and loading Splunk content."""

    def __init__(self, rule_dict: RuleDictionary, story_dict: StoryDictionary) -> None:
        self.rule_dict = rule_dict
        self.story_dict = story_dict
        self.rule_parser = SplunkRuleParser()
        self.story_parser = SplunkStoryParser()

    def load_rule_file(self, file_path: Path) -> Optional[SplunkRule]:
        """Parse and register a single Splunk rule YAML file."""
        if not file_path.exists():
            raise FileNotFoundError(f"Splunk file not found: {file_path}")

        try:
            content = file_path.read_text(encoding="utf-8")
            data = yaml.safe_load(content)

            # Determine if this is an Analytic Story or a Detection Rule
            # Standalone stories have categories or detections fields
            if "detections" in data or "category" in data and "search" not in data:
                story = self.story_parser.parse_story_file(data)
                self.story_dict.register_story(story)
                log.info("splunk_analytic_story_loaded", name=story.name)
                return None
            
            rule = self.rule_parser.parse_rule(data)
            self.rule_dict.register_rule(rule)
            log.info("splunk_rule_loaded", id=rule.id, name=rule.name)
            return rule
        except Exception as exc:
            log.error("failed_to_load_splunk_rule", file=file_path.name, error=str(exc))
            raise

    def load_directory(self, dir_path: Path) -> List[SplunkRule]:
        """Recursively scan and load all rules and stories inside the directory."""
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
                    continue
        return loaded_rules
