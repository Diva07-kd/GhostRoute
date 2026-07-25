"""
GhostRoute — LOLBAS External Database Loader
==============================================
Handles custom file-based ingestion of additional LOLBAS binary definitions.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional
import yaml
import structlog

from knowledge_packs.lolbas.models import (
    AttackMapping,
    LolbasCommandExample,
    LolbasEntry,
    OSSEMMapping,
    WindowsEventMapping,
)
from knowledge_packs.lolbas.parser.binary_dictionary import BinaryDictionary

log = structlog.get_logger(__name__)


class LolbasLoader:
    """Loader engine parsing YAML/JSON LOLBAS binary definitions."""

    def __init__(self, dictionary: BinaryDictionary) -> None:
        self.dictionary = dictionary

    def load_binary_from_file(self, file_path: Path) -> Optional[LolbasEntry]:
        """Load and register a custom LOLBAS entry from a definition file."""
        if not file_path.exists():
            raise FileNotFoundError(f"LOLBAS definition file not found: {file_path}")

        try:
            content = file_path.read_text(encoding="utf-8")
            if file_path.suffix.lower() == ".json":
                data = json.loads(content)
            else:
                data = yaml.safe_load(content)

            # Build sub-mappings
            commands = [
                LolbasCommandExample(
                    command=c["command"],
                    description=c["description"],
                    mitigation=c.get("mitigation"),
                )
                for c in data.get("commands", [])
            ]

            win_events = [
                WindowsEventMapping(
                    event_ids=we.get("event_ids", []),
                    description=we.get("description", ""),
                )
                for we in data.get("windows_events", [])
            ]

            ossem_map = OSSEMMapping(
                mapped_fields=data.get("ossem", {}).get("mapped_fields", {}),
            )

            att_data = data.get("attack", {})
            attack_map = AttackMapping(
                techniques=att_data.get("techniques", []),
                tactics=att_data.get("tactics", []),
                data_source=att_data.get("data_source", "Process"),
                data_component=att_data.get("data_component", "Process Creation"),
            )

            meta = LolbasEntry(
                name=data["name"],
                display_name=data["display_name"],
                aliases=data.get("aliases", []),
                executable_path=data["executable_path"],
                type=data["type"],
                supported_platforms=data.get("supported_platforms", []),
                description=data["description"],
                categories=data.get("categories", []),
                capabilities=data.get("capabilities", []),
                commands=commands,
                common_abuse_patterns=data.get("common_abuse_patterns", []),
                detection_notes=data.get("detection_notes", []),
                references=data.get("references", []),
                windows_events=win_events,
                ossem=ossem_map,
                attack=attack_map,
            )

            # Register
            self.dictionary.entries[meta.name.lower()] = meta
            log.info("custom_lolbas_entry_loaded", name=meta.name, type=meta.type)
            return meta
        except Exception as exc:
            log.error("failed_to_load_lolbas_file", file=file_path.name, error=str(exc))
            raise
