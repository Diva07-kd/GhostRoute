"""
GhostRoute — Canonical Rule Orchestrator
"""

from __future__ import annotations

import hashlib
from typing import Dict, Any, List
from ..models import CanonicalRule
from .metadata_normalizer import MetadataNormalizer
from .tag_normalizer import TagNormalizer
from .severity_normalizer import SeverityNormalizer
from .field_mapper import FieldMapper
from .platform_mapper import PlatformMapper
from .logsource_mapper import LogsourceMapper


class Canonicalizer:
    """
    Orchestrates normalizer classes to map parsed rule structures into CanonicalRules.
    """

    def __init__(self):
        self.metadata_norm = MetadataNormalizer()
        self.tag_norm = TagNormalizer()
        self.severity_norm = SeverityNormalizer()
        self.field_map = FieldMapper()
        self.platform_map = PlatformMapper()
        self.logsource_map = LogsourceMapper()

    def canonicalize(self, parsed: Dict[str, Any]) -> CanonicalRule:
        rule_id = parsed.get("id", "")
        provider = parsed.get("provider", "Generic")
        logic = parsed.get("detection_logic", "")

        # 1. Metadata
        meta = self.metadata_norm.normalize(parsed)

        # 2. Tags & MITRE ATT&CK
        tags, techniques, tactics = self.tag_norm.normalize_tags(parsed.get("tags", []))

        # 3. Severity
        severity = self.severity_norm.normalize(parsed.get("severity", "medium"))

        # 4. Fields
        fields = self.field_map.extract_fields_from_logic(logic)

        # 5. Platforms
        platforms = self.platform_map.normalize_platforms(parsed.get("platforms", ["windows"]))

        # 6. Log Sources
        log_sources = self.logsource_map.normalize_logsource(parsed.get("logsource", {}), logic)

        # 7. Hash
        hash_input = f"{rule_id}:{logic}:{meta['title']}"
        rule_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()

        return CanonicalRule(
            id=rule_id,
            title=meta["title"],
            description=meta["description"],
            author=meta["author"],
            provider=provider,
            version=meta["version"],
            status=meta["status"],
            severity=severity,
            level=parsed.get("level"),
            tags=tags,
            references=meta["references"],
            mitre_techniques=techniques,
            mitre_tactics=tactics,
            platforms=platforms,
            log_sources=log_sources,
            detection_logic=logic,
            conditions=parsed.get("conditions", ["selection"]),
            false_positives=parsed.get("false_positives", []),
            fields=fields,
            data_sources=[],
            data_components=[],
            required_telemetry=log_sources,
            dependencies=[],
            related_rules=parsed.get("related_rules", []),
            rule_hash=rule_hash
        )
