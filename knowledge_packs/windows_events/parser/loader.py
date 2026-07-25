"""
GhostRoute — Windows Event Database Loader
============================================
Handles custom file-based ingestion of additional Windows Event ID definitions.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional
import yaml
import structlog

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata
from knowledge_packs.windows_events.parser.event_dictionary import EventDictionary

log = structlog.get_logger(__name__)


class WindowsEventLoader:
    """Loader engine parsing YAML/JSON Windows Event metadata definitions."""

    def __init__(self, dictionary: EventDictionary) -> None:
        self.dictionary = dictionary

    def load_event_from_file(self, file_path: Path) -> Optional[WindowsEventMetadata]:
        """Load and register a custom Windows Event ID from a definition file."""
        if not file_path.exists():
            raise FileNotFoundError(f"Event metadata file not found: {file_path}")

        try:
            content = file_path.read_text(encoding="utf-8")
            if file_path.suffix.lower() == ".json":
                data = json.loads(content)
            else:
                data = yaml.safe_load(content)

            # Build sub-mappings
            ossem_data = data.get("ossem", {})
            ossem_map = OSSEMMapping(
                event_name=ossem_data.get("event_name", "generic_event"),
                mapped_fields=ossem_data.get("mapped_fields", {}),
            )

            attack_map = None
            if "attack" in data:
                att_data = data["attack"]
                attack_map = AttackMapping(
                    techniques=att_data.get("techniques", []),
                    data_source=att_data.get("data_source", "Unknown"),
                    data_component=att_data.get("data_component", "Unknown"),
                )

            meta = WindowsEventMetadata(
                event_id=str(data["event_id"]),
                provider=data["provider"],
                channel=data["channel"],
                category=data["category"],
                severity=data.get("severity", "Informational"),
                description=data["description"],
                trigger_conditions=data["trigger_conditions"],
                important_fields=data.get("important_fields", []),
                typical_frequency=data.get("typical_frequency", "Low"),
                common_false_positives=data.get("common_false_positives", []),
                recommended_investigation=data.get("recommended_investigation", []),
                references=data.get("references", []),
                ossem=ossem_map,
                attack=attack_map,
            )

            # Register
            self.dictionary.events[meta.event_id] = meta
            log.info("custom_windows_event_loaded", event_id=meta.event_id, provider=meta.provider)
            return meta
        except Exception as exc:
            log.error("failed_to_load_event_file", file=file_path.name, error=str(exc))
            raise
