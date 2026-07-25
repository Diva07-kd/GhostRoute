"""
GhostRoute — OSSEM Provider Mapping Loader
============================================
Discovers, parses, and loads vendor-specific provider mapping configurations.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional
import yaml
import structlog

from knowledge_packs.ossem_pack.parser.provider_registry import ProviderMetadata, ProviderRegistry

log = structlog.get_logger(__name__)


class ProviderLoader:
    """
    Parser and loader that registers log providers from code dictionaries or JSON/YAML configurations.
    """

    def __init__(self, registry: Optional[ProviderRegistry] = None) -> None:
        self.registry = registry or ProviderRegistry()

    def register_builtin_providers(self) -> None:
        """Register the built-in provider dictionaries from python modules."""
        from knowledge_packs.ossem_pack.parser.providers import PROVIDERS

        for name, mod in PROVIDERS.items():
            meta = ProviderMetadata(
                name=mod.PROVIDER_NAME,
                log_type=mod.LOG_TYPE,
                field_mappings=mod.FIELD_MAPPINGS,
                type_conversions=mod.TYPE_CONVERSIONS,
                default_values=mod.DEFAULT_VALUES,
                required_fields=mod.REQUIRED_FIELDS,
                attack_mappings=mod.ATTACK_MAPPINGS,
                schema_version=mod.SCHEMA_VERSION,
            )
            self.registry.register(meta)

    def load_provider_from_file(self, file_path: Path) -> Optional[ProviderMetadata]:
        """Load and register a custom log provider mapping configuration from JSON/YAML."""
        if not file_path.exists():
            raise FileNotFoundError(f"Provider config file not found: {file_path}")

        try:
            content = file_path.read_text(encoding="utf-8")
            if file_path.suffix.lower() == ".json":
                data = json.loads(content)
            else:
                data = yaml.safe_load(content)

            meta = ProviderMetadata(
                name=data["provider_name"],
                log_type=data["log_type"],
                field_mappings=data.get("field_mappings", {}),
                type_conversions=data.get("type_conversions", {}),
                default_values=data.get("default_values", {}),
                required_fields=data.get("required_fields", []),
                attack_mappings=data.get("attack_mappings", {}),
                schema_version=data.get("schema_version", "1.0.0"),
            )
            self.registry.register(meta)
            log.info("custom_provider_loaded", file=file_path.name, name=meta.name)
            return meta
        except Exception as exc:
            log.error("failed_to_load_provider_file", file=file_path.name, error=str(exc))
            raise
