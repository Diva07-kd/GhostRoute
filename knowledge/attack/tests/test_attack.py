"""
GhostRoute — MITRE ATT&CK STIX 2.1 Engine Unit Tests
=====================================================
Validates STIX parsing, relationship engines, sub-technique hierarchies, search indexes,
remediation resolvers, Navigator exports, integrity audits, and performance benchmarks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Any
import pytest
import sys

from knowledge.attack.downloader import ATTACKDownloader
from knowledge.attack.update_checker import ATTACKUpdateChecker
from knowledge.attack.bundle_loader import ATTACKBundleLoader
from knowledge.attack.object_registry import ObjectRegistry
from knowledge.attack.relationship_engine import RelationshipEngine
from knowledge.attack.relationship_cache import RelationshipCache
from knowledge.attack.hierarchy_builder import HierarchyBuilder
from knowledge.attack.taxonomy_engine import TaxonomyEngine
from knowledge.attack.graph_builder import ATTACKGraphBuilder
from knowledge.attack.dependency_graph import ATTACKDependencyGraph
from knowledge.attack.resolver import ATTACKResolver
from knowledge.attack.recommendation_engine import ATTACKRecommendationEngine
from knowledge.attack.search_engine import ATTACKSearchEngine
from knowledge.attack.index_builder import ATTACKIndexBuilder
from knowledge.attack.query import ATTACKQueryService
from knowledge.attack.version_manager import ATTACKVersionManager
from knowledge.attack.diff_engine import ATTACKDiffEngine
from knowledge.attack.cache_manager import ATTACKCacheManager
from knowledge.attack.statistics import ATTACKStatistics
from knowledge.attack.analytics import ATTACKAnalytics
from knowledge.attack.integrity_auditor import ATTACKIntegrityAuditor
from knowledge.attack.validators import PlatformValidator
from knowledge.attack.exporter import ATTACKExporter

# Navigator imports
from knowledge.attack.navigator.navigator_loader import NavigatorLayerLoader
from knowledge.attack.navigator.navigator_parser import NavigatorLayerParser
from knowledge.attack.navigator.navigator_exporter import NavigatorLayerExporter
from knowledge.attack.navigator.layer_builder import NavigatorLayerBuilder

# Benchmark import
from knowledge.attack.benchmark import ATTACKPerformanceBenchmark

from knowledge.attack.pack import MITREAttackKnowledgePack


@pytest.fixture
def mock_stix_data() -> Dict[str, Any]:
    """Provides representative mock STIX data for offline tests."""
    return ATTACKDownloader().get_embedded_mock_bundle()


def test_stix_download_and_version_check(mock_stix_data):
    """Verify update checks and bundle downloader checksum mappings."""
    downloader = ATTACKDownloader()
    bundle = downloader.get_embedded_mock_bundle()
    assert bundle["type"] == "bundle"
    assert len(downloader.get_bundle_hash()) > 0

    checker = ATTACKUpdateChecker("14.0")
    up_res = checker.check_for_updates()
    assert "update_available" in up_res


def test_stix_ingestion_and_validation(mock_stix_data):
    """Verify parsing STIX objects into strongly typed Pydantic models."""
    loader = ATTACKBundleLoader()
    bundle = loader.load_bundle(mock_stix_data)

    assert len(bundle.tactics) > 0
    assert "TA0001" in bundle.tactics
    assert "T1566.001" in bundle.techniques
    assert "M1049" in bundle.mitigations
    assert "G0016" in bundle.groups
    assert "S0002" in bundle.malware
    assert "S0195" in bundle.tools
    assert "C0024" in bundle.campaigns
    assert "DS0009" in bundle.data_sources
    assert len(bundle.relationships) > 0


def test_registries_and_relationship_engine(mock_stix_data):
    """Verify registry lookups, relationship traversals, and caches."""
    loader = ATTACKBundleLoader()
    bundle = loader.load_bundle(mock_stix_data)

    registry = ObjectRegistry()
    registry.register_bundle(bundle)

    rel_engine = RelationshipEngine(registry)
    rel_engine.build_relationships(bundle)

    # Check query direct relations
    related = rel_engine.get_related_objects("G0016", "uses", "out")
    assert len(related) > 0
    assert related[0].id == "T1059.001"

    # Test cache saving
    cache_path = Path(__file__).parent / "test_rel_cache.json"
    cache = RelationshipCache(cache_path)
    cache.save_cache(rel_engine._out_edges, rel_engine._in_edges)
    assert cache.load_cache() is True
    
    # Cleanup
    if cache_path.exists():
        cache_path.unlink()


def test_hierarchy_and_taxonomy_builders(mock_stix_data):
    """Verify technique subtechnique tree resolution and platform audits."""
    loader = ATTACKBundleLoader()
    bundle = loader.load_bundle(mock_stix_data)

    registry = ObjectRegistry()
    registry.register_bundle(bundle)

    h_builder = HierarchyBuilder(registry)
    h_builder.build_hierarchy(bundle)

    parent = h_builder.get_parent_technique("T1566.001")
    assert parent is not None
    assert parent.id == "T1566"

    children = h_builder.get_child_subtechniques("T1566")
    assert len(children) > 0
    assert children[0].id == "T1566.001"

    taxonomy = TaxonomyEngine()
    assert taxonomy.is_valid_platform("Windows") is True
    assert taxonomy.is_valid_tactic("Initial Access") is True


def test_graphs_resolvers_and_recommendations(mock_stix_data):
    """Verify multidigraphs, trace resolvers, and remediation builders."""
    loader = ATTACKBundleLoader()
    bundle = loader.load_bundle(mock_stix_data)

    registry = ObjectRegistry()
    registry.register_bundle(bundle)

    rel_engine = RelationshipEngine(registry)
    rel_engine.build_relationships(bundle)

    g_builder = ATTACKGraphBuilder(registry)
    g = g_builder.build_graph(bundle)
    assert g.number_of_nodes() > 0
    assert g.has_node("T1566.001")

    dep_builder = ATTACKDependencyGraph()
    dep_g = dep_builder.build_dependency_graph(list(bundle.techniques.values()))
    assert dep_g is not None

    resolver = ATTACKResolver(registry, rel_engine)
    context = resolver.resolve_technique_context("T1059.001")
    assert "associated_groups" in context
    assert len(context["associated_groups"]) > 0

    recommender = ATTACKRecommendationEngine(registry, rel_engine)
    recs = recommender.recommend_defenses(["T1566.001"])
    assert len(recs["remediation_mitigations"]) > 0


def test_searching_indexing_and_version_diffs(mock_stix_data):
    """Verify regex lookups, index O(1) searches, and version diff engine."""
    loader = ATTACKBundleLoader()
    bundle = loader.load_bundle(mock_stix_data)

    registry = ObjectRegistry()
    registry.register_bundle(bundle)

    idx_builder = ATTACKIndexBuilder()
    idx_builder.rebuild_indexes(bundle)

    searcher = ATTACKSearchEngine(registry, idx_builder)
    res = searcher.search("PowerShell")
    assert len(res) > 0
    assert res[0].id == "T1059.001"

    plat_res = searcher.search_by_platform("Windows")
    assert len(plat_res) > 0

    regex_res = searcher.search_by_regex(r"PowerShell")
    assert len(regex_res) > 0

    # Diff engine test
    diff_engine = ATTACKDiffEngine()
    diffs = diff_engine.compare_bundles(bundle, bundle)
    assert len(diffs["added_techniques"]) == 0


def test_integrity_statistics_and_serialization(mock_stix_data):
    """Verify integrity audits, stats compilers, and cache serialization."""
    loader = ATTACKBundleLoader()
    bundle = loader.load_bundle(mock_stix_data)

    registry = ObjectRegistry()
    registry.register_bundle(bundle)

    auditor = ATTACKIntegrityAuditor(registry)
    errors = auditor.audit_integrity(bundle)
    assert len(errors) == 0

    stats_compiler = ATTACKStatistics()
    stats = stats_compiler.generate_stats(bundle)
    assert stats["techniques_count"] > 0

    analytics_compiler = ATTACKAnalytics()
    analytics = analytics_compiler.calculate_analytics(bundle)
    assert analytics["relationship_density"] > 0

    cache_dir = Path(__file__).parent / "test_cache"
    cache_manager = ATTACKCacheManager(cache_dir)
    cache_manager.save_parsed_bundle(bundle)
    loaded_bundle = cache_manager.load_parsed_bundle()
    assert loaded_bundle is not None
    assert loaded_bundle.version.version == bundle.version.version

    # Cleanup
    if (cache_dir / "attack_parsed_cache.json").exists():
        (cache_dir / "attack_parsed_cache.json").unlink()
    if cache_dir.exists():
        cache_dir.rmdir()


def test_exporters_and_navigator_layers(mock_stix_data):
    """Verify markdown, HTML, Neo4j, and color-coded Navigator layer generation."""
    loader = ATTACKBundleLoader()
    bundle = loader.load_bundle(mock_stix_data)

    registry = ObjectRegistry()
    registry.register_bundle(bundle)

    g_builder = ATTACKGraphBuilder(registry)
    exporter = ATTACKExporter(g_builder)

    md = exporter.export_markdown(bundle)
    html = exporter.export_html(bundle)
    csv_data = exporter.export_csv(bundle)
    graphml = exporter.export_graphml(bundle)
    neo4j = exporter.export_neo4j_csv(bundle)

    assert "MITRE ATT&CK Enterprise" in md
    assert "<html>" in html
    assert "Technique ID" in csv_data
    assert "<graphml" in graphml
    assert "nodes_csv" in neo4j

    # Navigator Layer test
    nav_loader = NavigatorLayerLoader()
    nav_parser = NavigatorLayerParser()
    nav_exporter = NavigatorLayerExporter()
    nav_builder = NavigatorLayerBuilder()

    coverage_json = nav_builder.build_coverage_layer(
        "Detection Coverage",
        "Heat map of active detection coverage",
        {"T1566.001": 80.0, "T1059.001": 40.0}
    )
    assert "Detection Coverage" in coverage_json

    layer = nav_loader.load_layer(json.loads(coverage_json))
    techs = nav_parser.parse_techniques(layer)
    assert len(techs) == 2
    assert techs[0]["score"] == 80.0


def test_knowledge_pack_integration(mock_stix_data):
    """Verify Knowledge Pack base class lifecycle implementation."""
    pack = MITREAttackKnowledgePack()
    assert pack.initialize() is True
    
    # Load with mocked downloader method to prevent network requests
    pack.downloader.fetch_bundle = lambda force=False: mock_stix_data
    assert pack.load() is True

    # Validate
    assert len(pack.validate_contents()) == 0

    # Stats
    stats = pack.get_statistics()
    assert stats["techniques_count"] > 0

    # Query APIs
    q_service = pack.query_service
    assert q_service.get_technique("T1059.001") is not None
    assert q_service.get_tactic("execution") is not None

    # Benchmark test
    benchmark = ATTACKPerformanceBenchmark()
    bench_res = benchmark.run_benchmarks(mock_stix_data, ["PowerShell"])
    assert bench_res["ingestion_time_seconds"] >= 0.0

    assert pack.unload() is True
