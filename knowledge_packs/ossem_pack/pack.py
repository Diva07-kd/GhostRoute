"""
GhostRoute — OSSEM Knowledge Pack Engine
==========================================
Coordinates ingestion, remapping, canonical event builders, Pydantic CDM normalization,
query APIs, statistics compiler, and JSON/CSV/YAML exporters.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from knowledge_packs.ossem_pack.models import Event
from knowledge_packs.ossem_pack.parser.canonical_builder import CanonicalEventBuilder
from knowledge_packs.ossem_pack.parser.loader import ProviderLoader
from knowledge_packs.ossem_pack.parser.mapping_engine import MappingEngine
from knowledge_packs.ossem_pack.parser.provider_registry import ProviderRegistry
from knowledge_packs.ossem_pack.parser.validator import OssemConfigValidator
from knowledge_packs.ossem_pack.query import OssemQueryService
from knowledge_packs.ossem_pack.statistics import OssemStatistics

log = structlog.get_logger(__name__)


class OssemKnowledgePack(BaseKnowledgePack):
    """
    Unified OSSEM Common Telemetry Model and Field Mapping Knowledge Pack.
    """

    def __init__(
        self,
        metadata: PackMetadata,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata = metadata

        # Registry & Engines
        self.registry = ProviderRegistry()
        self.loader = ProviderLoader(registry=self.registry)
        self.mapper = MappingEngine()
        self.builder = CanonicalEventBuilder()
        self.validator = OssemConfigValidator()
        
        # Query & Stats Services
        self.query_service = OssemQueryService(registry=self.registry)
        self.stats_service = OssemStatistics(registry=self.registry)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        """
        Scan configuration directory and load standard provider mappings.
        """
        try:
            self.loader.register_builtin_providers()
            log.info("ossem_builtin_providers_loaded_successfully")
            return True
        except Exception as exc:
            self.error_message = f"Provider registration failed: {exc}"
            log.error("ossem_initialization_failed", error=str(exc))
            return False

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        """
        Validate all registered provider mappings for schema conflicts or errors.
        """
        errors = []
        for provider in self.registry.list_providers():
            provider_errors = self.validator.validate_provider(provider)
            if provider_errors:
                errors.extend([f"[{provider.name}] {err}" for err in provider_errors])
        return errors

    # =======================================================================
    # Telemetry Normalization Pipeline
    # =======================================================================

    def normalize_log(
        self,
        raw_log: Dict[str, Any],
        provider_name: str,
    ) -> Event:
        """
        Normalize a flat vendor log dictionary into a nested OSSEM Event.
        """
        provider = self.registry.lookup(provider_name)
        if not provider:
            raise ValueError(f"Telemetry provider '{provider_name}' not registered in OSSEM.")

        # 1. Remap raw keys and cast types
        mapped_data = self.mapper.map_event_fields(raw_log, provider)

        # 2. Lookup ATT&CK Data Component mappings
        event_code = str(mapped_data.get("event_code", ""))
        attack_mapping = provider.attack_mappings.get(event_code)

        # 3. Assemble nested Pydantic CDM Event
        event = self.builder.build_event(
            mapped_data=mapped_data,
            provider_name=provider.name,
            event_code_mapping=attack_mapping,
        )

        return event

    # =======================================================================
    # Exporter APIs
    # =======================================================================

    def export_json(self, data_type: str) -> str:
        """Export provider mappings or statistics to JSON string."""
        if data_type == "providers":
            data = [
                {
                    "name": p.name,
                    "log_type": p.log_type,
                    "schema_version": p.schema_version,
                    "mappings": p.field_mappings,
                }
                for p in self.registry.list_providers()
            ]
        elif data_type == "statistics":
            data = self.stats_service.get_statistics()
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str) -> str:
        """Export provider mappings or statistics to YAML string."""
        if data_type == "providers":
            data = {
                p.name: {
                    "log_type": p.log_type,
                    "schema_version": p.schema_version,
                    "mappings": p.field_mappings,
                }
                for p in self.registry.list_providers()
            }
        elif data_type == "statistics":
            data = self.stats_service.get_statistics()
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str) -> str:
        """Export provider mapping fields to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "providers":
            writer.writerow(["Provider Name", "Vendor Log Field", "Canonical OSSEM Field"])
            for p in self.registry.list_providers():
                for vendor_f, OSSEM_f in p.field_mappings.items():
                    writer.writerow([p.name, vendor_f, OSSEM_f])
        elif data_type == "statistics":
            stats = self.stats_service.get_statistics()
            writer.writerow(["Metric", "Value"])
            for key, val in stats.items():
                if not isinstance(val, (dict, list)):
                    writer.writerow([key, val])
        else:
            raise ValueError(f"Unsupported CSV export data type: {data_type}")

        return output.getvalue()
