"""
GhostRoute — Enterprise Detection Content Engine Knowledge Pack
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, List, Optional, Dict
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus

from .models import DetectionBundle, DetectionVersion, CanonicalRule
from .downloader import RuleDownloader
from .update_checker import DetectionUpdateChecker
from .bundle_loader import DetectionBundleLoader
from .object_registry import DetectionObjectRegistry
from .index_builder import DetectionIndexBuilder
from .query import DetectionQueryService
from .resolver import DetectionResolver
from .recommendation_engine import DetectionRecommendationEngine
from .dependency_engine import RuleDependencyEngine
from .quality_engine import RuleQualityEngine
from .lifecycle_manager import RuleLifecycleManager
from .duplicate_resolver import DuplicateRuleResolver
from .correlation_metadata import CorrelationMetadataBuilder
from .coverage_engine import DetectionCoverageEngine
from .execution.simulation_engine import RuleSimulationEngine
from .search_engine import DetectionSearchEngine
from .version_manager import DetectionVersionManager
from .diff_engine import DetectionDiffEngine
from .cache_manager import DetectionCacheManager
from .statistics import DetectionStatistics
from .analytics import DetectionAnalytics
from .integrity_auditor import DetectionIntegrityAuditor
from .validators import DetectionValidator
from .exporter import DetectionExporter

log = structlog.get_logger(__name__)


class EnterpriseDetectionContentPack(BaseKnowledgePack):
    """
    Complete dynamic Enterprise Detection Content Knowledge Pack lifecycle adapter.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None

        self.loader = DetectionBundleLoader()
        self.registry = DetectionObjectRegistry()
        self.index_builder = DetectionIndexBuilder()
        self.query_service = DetectionQueryService(self.registry, self.index_builder)
        
        self.resolver = DetectionResolver()
        self.recommendation_engine = DetectionRecommendationEngine(self.registry, self.index_builder)
        
        self.dependency_engine = RuleDependencyEngine()
        self.quality_engine = RuleQualityEngine()
        self.lifecycle_manager = RuleLifecycleManager()
        self.duplicate_resolver = DuplicateRuleResolver()
        self.correlation_builder = CorrelationMetadataBuilder()
        self.coverage_engine = DetectionCoverageEngine()
        self.simulation_engine = RuleSimulationEngine()

        self.search_engine = DetectionSearchEngine(self.registry, self.index_builder)
        self.diff_engine = DetectionDiffEngine()
        
        import os
        cache_dir = Path(os.getenv("APPDATA", ".")) / "ghostroute" / "cache" / "rules"
        self.cache_manager = DetectionCacheManager(cache_dir)
        self.stats_compiler = DetectionStatistics()
        self.analytics_compiler = DetectionAnalytics()
        
        self.auditor = DetectionIntegrityAuditor(self.registry)
        self.validator = DetectionValidator(self.registry)
        self.exporter = DetectionExporter()
        self.version_manager = None

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("pack_id", "knowledge-detection-content"),
                    title=data.get("name", "Enterprise Detection Content Engine Pack"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Core Team"),
                    license=data.get("license", "Apache-2.0"),
                    priority=data.get("priority", 100),
                )
            else:
                self._metadata = PackMetadata(
                    name="knowledge-detection-content",
                    title="Enterprise Detection Content Engine Pack",
                    description="Unified detection rule content engine.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=100,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Clear state and registries."""
        self.registry.clear()
        self.index_builder.rebuild_indexes(
            DetectionBundle(
                version=DetectionVersion(version="1.0.0", bundle_hash=""),
                rules={}
            )
        )
        log.info("detection_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        """
        Loads the detection bundle, runs enrichments, scores, correlations, and registers.
        """
        log.info("loading_detection_content_knowledge_pack")
        
        bundle = self.registry.get_bundle()
        if not bundle:
            bundle = self.loader.load_bundle()
            rules_list = list(bundle.rules.values())
            
            for r in rules_list:
                self.resolver.enrich_rule(r)
                
            for r in rules_list:
                r.quality_score = self.quality_engine.calculate_quality(r)
                
            self.correlation_builder.build_correlations(rules_list)
            self.registry.register_bundle(bundle)

        self.index_builder.rebuild_indexes(bundle)
        
        self.version_manager = DetectionVersionManager(bundle.version)
        self.version_manager.register_metadata(list(bundle.rules.values()))
        
        self.status = PackStatus.ACTIVE
        log.info("detection_pack_loaded_active", version=bundle.version.version)
        return True

    def unload(self) -> bool:
        """Deactivate status and release registry references."""
        self.status = PackStatus.UNLOADED
        self.registry.clear()
        log.info("detection_pack_unloaded")
        return True

    def validate_contents(self) -> List[str]:
        bundle = self.registry.get_bundle()
        if not bundle:
            return ["No bundle registered to validate."]
        return self.validator.validate_bundle_integrity(bundle)

    def get_statistics(self) -> Dict[str, Any]:
        bundle = self.registry.get_bundle()
        if not bundle:
            return {}
        return self.stats_compiler.generate_stats(bundle)

    def ingest_production_content(self, force: bool = False) -> Dict[str, Any]:
        """
        Ingests the official remote repositories, extracts zip archives, parses in parallel,
        normalizes and populates the SQLite database.
        """
        cache_dir = Path(os.getenv("APPDATA", ".")) / "ghostroute" / "cache" / "rules"
        extracted_base = cache_dir / "extracted"
        extracted_base.mkdir(parents=True, exist_ok=True)
        
        for name, provider in self.loader.providers.items():
            zip_path = provider.downloader.download_archive(force=force)
            if zip_path:
                provider.downloader.extract_archive(zip_path)
                
        # Parse all rules recursively
        rules, parse_report = self.loader.parse_production_repositories(extracted_base)
        
        # Load ATT&CK knowledge pack dynamically to resolve tactics and details
        if not self.resolver._attack_loaded and self.resolver.attack_pack:
            try:
                self.resolver.attack_pack.initialize()
                self.resolver.attack_pack.load()
                self.resolver._attack_loaded = True
            except Exception:
                pass
                
        # Enrich and score
        for r in rules:
            self.resolver.enrich_rule(r)
            r.quality_score = self.quality_engine.calculate_quality(r)
            
        # De-duplicate
        unique_rules, dup_map = self.duplicate_resolver.resolve_duplicates(rules)
        
        # Build correlations
        self.correlation_builder.build_correlations(unique_rules)
        
        # Write to SQLite
        self.registry.register_rules(unique_rules)
        
        # Update Version Manager bundle hash
        import hashlib
        sorted_ids = sorted(r.id for r in unique_rules)
        hash_input = "".join(f"{rid}:{r.rule_hash}" for rid, r in zip(sorted_ids, unique_rules))
        bundle_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()
        
        bundle = DetectionBundle(
            version=DetectionVersion(version="1.0.0", bundle_hash=bundle_hash),
            rules={r.id: r for r in unique_rules}
        )
        self.registry.register_bundle(bundle)
        self.index_builder.rebuild_indexes(bundle)
        
        return {
            "parse_report": parse_report,
            "duplicates_resolved_count": sum(len(v) for v in dup_map.values()),
            "canonical_rules_registered": len(unique_rules),
            "statistics": self.get_statistics()
        }
