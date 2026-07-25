"""
GhostRoute — MITRE ATT&CK Enterprise STIX 2.1 Knowledge Pack
============================================================
Dynamically downloads, validates, parses, indexes, and queries the complete MITRE ATT&CK database.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional, Dict
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus

from .downloader import ATTACKDownloader
from .update_checker import ATTACKUpdateChecker
from .bundle_loader import ATTACKBundleLoader
from .object_registry import ObjectRegistry
from .relationship_engine import RelationshipEngine
from .relationship_cache import RelationshipCache
from .hierarchy_builder import HierarchyBuilder
from .taxonomy_engine import TaxonomyEngine
from .graph_builder import ATTACKGraphBuilder
from .dependency_graph import ATTACKDependencyGraph
from .resolver import ATTACKResolver
from .recommendation_engine import ATTACKRecommendationEngine
from .search_engine import ATTACKSearchEngine
from .index_builder import ATTACKIndexBuilder
from .query import ATTACKQueryService
from .version_manager import ATTACKVersionManager
from .diff_engine import ATTACKDiffEngine
from .cache_manager import ATTACKCacheManager
from .statistics import ATTACKStatistics
from .integrity_auditor import ATTACKIntegrityAuditor
from .validators import PlatformValidator
from .exporter import ATTACKExporter

log = structlog.get_logger(__name__)


class MITREAttackKnowledgePack(BaseKnowledgePack):
    """
    Complete dynamic MITRE ATT&CK Knowledge Pack lifecycle adapter.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None
        
        # Ingestion components
        self.downloader = ATTACKDownloader()
        self.loader = ATTACKBundleLoader()
        
        # Registry and relationship processing
        self.registry = ObjectRegistry()
        self.rel_engine = RelationshipEngine(self.registry)
        self.hierarchy_builder = HierarchyBuilder(self.registry)
        self.taxonomy_engine = TaxonomyEngine()
        
        # Graphs and recommendations
        self.graph_builder = ATTACKGraphBuilder(self.registry)
        self.dependency_graph = ATTACKDependencyGraph()
        self.resolver = ATTACKResolver(self.registry, self.rel_engine)
        self.recommendation_engine = ATTACKRecommendationEngine(self.registry, self.rel_engine)

        # Search and queries
        self.index_builder = ATTACKIndexBuilder()
        self.search_engine = ATTACKSearchEngine(self.registry, self.index_builder)
        self.query_service = ATTACKQueryService(self.registry, self.search_engine, self.rel_engine)
        
        # Versioning, Caching and Audits
        self.version_manager = None
        self.diff_engine = ATTACKDiffEngine()
        self.cache_manager = ATTACKCacheManager(self.downloader.cache_dir)
        self.stats_compiler = ATTACKStatistics()
        self.auditor = ATTACKIntegrityAuditor(self.registry)
        self.validator = PlatformValidator(self.registry)
        self.exporter = ATTACKExporter(self.graph_builder)

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("pack_id", "knowledge-attack-stix"),
                    title=data.get("name", "MITRE ATT&CK STIX Pack"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Core Team"),
                    license=data.get("license", "Apache-2.0"),
                    priority=data.get("priority", 100),
                )
            else:
                self._metadata = PackMetadata(
                    name="knowledge-attack-stix",
                    title="MITRE ATT&CK STIX 2.1 Engine Pack",
                    description="Dynamic STIX-based ATT&CK database search, query and navigation engine.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=100,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Clear state and registries."""
        self.registry.clear()
        empty_bundle = self.loader.load_bundle({"type": "bundle", "id": "bundle--empty", "spec_version": "2.1", "objects": []})
        self.rel_engine.build_relationships(empty_bundle)
        self.index_builder.rebuild_indexes(empty_bundle)
        log.info("mitre_attack_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        """
        Loads the STIX bundle data, parses structures, and populates relationship indices.
        """
        log.info("loading_mitre_attack_stix_knowledge_pack")
        
        # Check cache manager first
        bundle = self.cache_manager.load_parsed_bundle()
        if not bundle:
            # Download and parse
            raw_stix = self.downloader.fetch_bundle()
            bundle = self.loader.load_bundle(raw_stix)
            # Save parsed bundle to cache
            self.cache_manager.save_parsed_bundle(bundle)

        # Register in-memory elements
        self.registry.register_bundle(bundle)
        self.rel_engine.build_relationships(bundle)
        self.hierarchy_builder.build_hierarchy(bundle)
        self.index_builder.rebuild_indexes(bundle)
        
        # Initialize Version Manager
        self.version_manager = ATTACKVersionManager(bundle.version)
        self.version_manager.register_metadata(list(bundle.techniques.values()))
        
        self.status = PackStatus.ACTIVE
        log.info("mitre_attack_pack_loaded_active", version=bundle.version.version)
        return True

    def unload(self) -> bool:
        """Deactivate status and release registry references."""
        self.status = PackStatus.UNLOADED
        self.registry = ObjectRegistry()
        log.info("mitre_attack_pack_unloaded")
        return True

    def validate_contents(self) -> List[str]:
        """Runs integrity auditor checks to verify schema validity and relationships."""
        bundle = self.registry.get_bundle()
        if not bundle:
            return ["No bundle registered to validate."]
        return self.validator.validate_bundle_integrity(bundle)

    def get_statistics(self) -> Dict[str, Any]:
        """Compiles metric counters from the registered bundle."""
        bundle = self.registry.get_bundle()
        if not bundle:
            return {}
        return self.stats_compiler.generate_stats(bundle)
