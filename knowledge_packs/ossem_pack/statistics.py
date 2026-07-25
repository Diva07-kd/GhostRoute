"""
GhostRoute — OSSEM Statistics Aggregator
==========================================
Generates metrics and diagnostic coverage reports for telemetry providers
and OSSEM Common Data Model field mappings.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.ossem_pack.parser.provider_registry import ProviderRegistry
from knowledge_packs.ossem_pack.parser.validator import VALID_OSSEM_FIELDS, OssemConfigValidator


class OssemStatistics:
    """
    Compiles detailed metrics and mapping rate percentages for registered providers.
    """

    def __init__(self, registry: ProviderRegistry) -> None:
        self.registry = registry
        self.validator = OssemConfigValidator()

    def get_statistics(self) -> Dict[str, Any]:
        """Aggregate stats across all registered providers."""
        providers = self.registry.list_providers()

        total_fields_mapped = 0
        total_attack_mappings = 0
        total_warnings = 0
        
        provider_stats = []

        for p in providers:
            warnings = self.validator.validate_provider(p)
            total_warnings += len(warnings)

            total_fields_mapped += len(p.field_mappings)
            total_attack_mappings += len(p.attack_mappings)

            provider_stats.append({
                "name": p.name,
                "log_type": p.log_type,
                "fields_mapped": len(p.field_mappings),
                "attack_linked_codes": len(p.attack_mappings),
                "warnings_count": len(warnings),
            })

        # Calculate missing mappings from standard OSSEM fields
        mapped_canon_fields = set()
        for p in providers:
            mapped_canon_fields.update(p.field_mappings.values())

        missing_canon_fields = sorted(list(VALID_OSSEM_FIELDS - mapped_canon_fields))

        coverage_pct = (
            (len(mapped_canon_fields) / len(VALID_OSSEM_FIELDS)) * 100
            if VALID_OSSEM_FIELDS
            else 0.0
        )

        return {
            "total_providers": len(providers),
            "total_canonical_fields": len(VALID_OSSEM_FIELDS),
            "mapped_canonical_fields": len(mapped_canon_fields),
            "missing_canonical_fields_count": len(missing_canon_fields),
            "missing_canonical_fields": missing_canon_fields,
            "overall_field_coverage_pct": round(coverage_pct, 2),
            "total_fields_mapped_across_providers": total_fields_mapped,
            "total_attack_mappings_across_providers": total_attack_mappings,
            "total_validation_warnings": total_warnings,
            "providers": provider_stats,
        }
