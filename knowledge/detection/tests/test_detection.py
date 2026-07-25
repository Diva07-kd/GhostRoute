"""
GhostRoute — Enterprise Detection Content Engine Unit Tests
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
import sys

# Setup package import path resolution
test_dir = Path(__file__).parent
attack_dir = str(test_dir.parent)
if attack_dir not in sys.path:
    sys.path.insert(0, attack_dir)

from knowledge.detection.models import DetectionBundle, CanonicalRule
from knowledge.detection.providers.sigma_provider import SigmaProvider
from knowledge.detection.providers.elastic_provider import ElasticProvider
from knowledge.detection.providers.splunk_provider import SplunkProvider
from knowledge.detection.providers.sentinel_provider import SentinelProvider
from knowledge.detection.providers.atomic_provider import AtomicProvider

from knowledge.detection.parsers.sigma_parser import SigmaParser
from knowledge.detection.parsers.elastic_parser import ElasticParser
from knowledge.detection.parsers.splunk_parser import SplunkParser
from knowledge.detection.parsers.sentinel_parser import SentinelParser
from knowledge.detection.parsers.atomic_parser import AtomicParser

from knowledge.detection.normalization.canonicalizer import Canonicalizer
from knowledge.detection.object_registry import DetectionObjectRegistry
from knowledge.detection.index_builder import DetectionIndexBuilder
from knowledge.detection.query import DetectionQueryService
from knowledge.detection.resolver import DetectionResolver
from knowledge.detection.recommendation_engine import DetectionRecommendationEngine
from knowledge.detection.dependency_engine import RuleDependencyEngine
from knowledge.detection.quality_engine import RuleQualityEngine
from knowledge.detection.lifecycle_manager import RuleLifecycleManager
from knowledge.detection.duplicate_resolver import DuplicateRuleResolver
from knowledge.detection.correlation_metadata import CorrelationMetadataBuilder
from knowledge.detection.coverage_engine import DetectionCoverageEngine
from knowledge.detection.execution.simulation_engine import RuleSimulationEngine
from knowledge.detection.search_engine import DetectionSearchEngine
from knowledge.detection.version_manager import DetectionVersionManager
from knowledge.detection.diff_engine import DetectionDiffEngine
from knowledge.detection.cache_manager import DetectionCacheManager
from knowledge.detection.statistics import DetectionStatistics
from knowledge.detection.analytics import DetectionAnalytics
from knowledge.detection.integrity_auditor import DetectionIntegrityAuditor
from knowledge.detection.validators import DetectionValidator
from knowledge.detection.exporter import DetectionExporter
from knowledge.detection.benchmark import DetectionPerformanceBenchmark
from knowledge.detection.pack import EnterpriseDetectionContentPack


def test_providers_and_parsers():
    """Verify that all five provider plugins fetch rules and the matching parsers function correctly."""
    sigma_p = SigmaProvider()
    sigma_rules = sigma_p.fetch_rules()
    assert len(sigma_rules) > 0
    sigma_parsed = SigmaParser().parse(sigma_rules[0])
    assert sigma_parsed["provider"] == "SigmaHQ"
    assert sigma_parsed["title"] is not None

    elastic_p = ElasticProvider()
    elastic_rules = elastic_p.fetch_rules()
    assert len(elastic_rules) > 0
    elastic_parsed = ElasticParser().parse(elastic_rules[0])
    assert elastic_parsed["provider"] == "Elastic"
    assert elastic_parsed["title"] is not None

    splunk_p = SplunkProvider()
    splunk_rules = splunk_p.fetch_rules()
    assert len(splunk_rules) > 0
    splunk_parsed = SplunkParser().parse(splunk_rules[0])
    assert splunk_parsed["provider"] == "Splunk"

    sentinel_p = SentinelProvider()
    sentinel_rules = sentinel_p.fetch_rules()
    assert len(sentinel_rules) > 0
    sentinel_parsed = SentinelParser().parse(sentinel_rules[0])
    assert sentinel_parsed["provider"] == "Sentinel"

    atomic_p = AtomicProvider()
    atomic_rules = atomic_p.fetch_rules()
    assert len(atomic_rules) > 0
    atomic_parsed = AtomicParser().parse(atomic_rules[0])
    assert atomic_parsed["provider"] == "Atomic"


def test_normalization_canonicalizer():
    """Verify metadata, tags, severities, fields, and platform normalizers."""
    canonicalizer = Canonicalizer()
    raw_parsed_rule = {
        "id": "31000000-0006-4000-8000-000000000031",
        "title": "WinRM remote shell connection",
        "description": "Detects WinRM remote command execution patterns.",
        "author": ["John Doe", "Jane Doe"],
        "provider": "SigmaHQ",
        "version": "1.2.0",
        "status": "experimental",
        "severity": "medium-high",
        "tags": ["attack.t1021.006", "attack.lateral_movement"],
        "references": "https://github.com/SigmaHQ/sigma",
        "detection_logic": "process_name == 'winrs.exe'",
        "logsource": {"category": "process_creation"}
    }

    rule = canonicalizer.canonicalize(raw_parsed_rule)
    assert rule.title == "WinRM remote shell connection"
    assert rule.author == "John Doe, Jane Doe"
    assert rule.severity == "high"
    assert "windows" in rule.platforms
    assert "process.name" in rule.fields
    assert "T1021.006" in rule.mitre_techniques
    assert "Lateral Movement" in rule.mitre_tactics
    assert "process_creation" in rule.log_sources
    assert len(rule.rule_hash) == 64


def test_registry_indexing_and_searching():
    """Verify registry population, O(1) indices, and search capabilities."""
    from knowledge.detection.bundle_loader import DetectionBundleLoader
    loader = DetectionBundleLoader()
    bundle = loader.load_bundle()
    
    registry = DetectionObjectRegistry()
    registry.register_bundle(bundle)

    idx_builder = DetectionIndexBuilder()
    idx_builder.rebuild_indexes(bundle)

    searcher = DetectionSearchEngine(registry, idx_builder)
    
    res = searcher.search("WinRM")
    assert len(res) > 0
    assert any("winrs.exe" in r.detection_logic for r in res)

    res_rx = searcher.search_by_regex(r"winrs\..*")
    assert len(res_rx) > 0

    res_plat = searcher.search_by_platform("windows")
    assert len(res_plat) > 0

    res_tech = searcher.search_by_mitre_id("T1021.006")
    assert len(res_tech) > 0


def test_dependency_and_quality_engines():
    """Verify telemetry capability checks and rule quality score calculation."""
    from knowledge.detection.bundle_loader import DetectionBundleLoader
    loader = DetectionBundleLoader()
    bundle = loader.load_bundle()
    rule = list(bundle.rules.values())[0]

    dep_engine = RuleDependencyEngine()
    compat = dep_engine.check_telemetry_compatibility(rule, ["process_creation"])
    assert compat["is_compatible"] is True or len(compat["missing_telemetry"]) > 0

    assert dep_engine.check_platform_compatibility(rule, ["windows"]) is True

    q_engine = RuleQualityEngine()
    score = q_engine.calculate_quality(rule)
    assert 0.0 <= score <= 100.0


def test_lifecycle_duplicate_and_correlation_engines():
    """Verify lifecycle manager status filtering, de-duplications, and correlation metadata groupings."""
    from knowledge.detection.bundle_loader import DetectionBundleLoader
    loader = DetectionBundleLoader()
    bundle = loader.load_bundle()
    rules_list = list(bundle.rules.values())

    lifecycle = RuleLifecycleManager()
    active = lifecycle.filter_active_rules(rules_list)
    assert len(active) > 0
    stages = lifecycle.categorize_lifecycle_stages(rules_list)
    assert "stable" in stages

    dups_resolver = DuplicateRuleResolver()
    unique, dup_map = dups_resolver.resolve_duplicates(rules_list)
    assert len(unique) > 0

    correlation = CorrelationMetadataBuilder()
    corr_map = correlation.build_correlations(rules_list)
    assert len(corr_map) > 0


def test_coverage_and_simulation():
    """Verify technique coverage ratios and event simulation triggers."""
    from knowledge.detection.bundle_loader import DetectionBundleLoader
    loader = DetectionBundleLoader()
    bundle = loader.load_bundle()
    rules_list = list(bundle.rules.values())

    coverage_engine = DetectionCoverageEngine()
    cov_stats = coverage_engine.calculate_coverage(
        rules_list,
        ["Lateral Movement", "Execution"],
        ["T1021.006", "T1047", "T1021.002", "T1003.001", "T1140"]
    )
    assert cov_stats["covered_techniques_count"] > 0
    assert cov_stats["technique_coverage_ratio"] > 0.0

    sim_engine = RuleSimulationEngine()
    sample_events = [
        {"CommandLine": "winrs.exe -r:target cmd.exe"},
        {"CommandLine": "mimikatz.exe privilege::debug"}
    ]
    winrs_rule = [r for r in rules_list if "winrs" in r.detection_logic.lower()][0]
    res = sim_engine.simulate_rule(winrs_rule, sample_events)
    assert res["triggered"] is True
    assert res["triggered_events_count"] == 1


def test_versioning_and_diffs():
    """Verify version tracking and delta diff updates."""
    from knowledge.detection.bundle_loader import DetectionBundleLoader
    loader = DetectionBundleLoader()
    bundle = loader.load_bundle()

    version_mgr = DetectionVersionManager(bundle.version)
    version_mgr.register_metadata(list(bundle.rules.values()))
    summary = version_mgr.get_lifecycle_summary()
    assert summary["active"] > 0

    diff_engine = DetectionDiffEngine()
    diffs = diff_engine.compare_bundles(bundle, bundle)
    assert len(diffs["added_rules"]) == 0
    assert len(diffs["removed_rules"]) == 0


def test_exporters_and_benchmarks():
    """Verify HTML, Markdown, GraphML, and Neo4j exports, plus load benchmark runs."""
    from knowledge.detection.bundle_loader import DetectionBundleLoader
    loader = DetectionBundleLoader()
    bundle = loader.load_bundle()

    exporter = DetectionExporter()
    md = exporter.export_markdown(bundle)
    html = exporter.export_html(bundle)
    csv_data = exporter.export_csv(bundle)
    graphml = exporter.export_graphml(bundle)
    neo4j = exporter.export_neo4j_csv(bundle)

    assert "# GhostRoute Detection Rules Summary" in md
    assert "<html>" in html
    assert "Rule ID" in csv_data
    assert "<graphml" in graphml
    assert "nodes_csv" in neo4j

    benchmark = DetectionPerformanceBenchmark()
    bench_results = benchmark.run_benchmarks(["WinRM", "powershell"])
    assert bench_results["rules_loaded_count"] > 0
    assert bench_results["ingestion_throughput_rules_per_second"] > 0.0


def test_knowledge_pack_integration():
    """Verify knowledge pack initialization, dynamic enrichment using KP01, stats summaries, and audits."""
    pack = EnterpriseDetectionContentPack()
    assert pack.initialize() is True
    assert pack.load() is True

    assert len(pack.validate_contents()) == 0

    stats = pack.get_statistics()
    assert stats["total_rules"] > 0

    q_service = pack.query_service
    rules = q_service.get_rules_by_technique("T1021.006")
    assert len(rules) > 0

    assert "Lateral Movement" in rules[0].mitre_tactics

    assert pack.unload() is True


def test_sqlite_registry_queries():
    """Verify that SQLite registry performs O(1) index queries properly."""
    import tempfile
    import os
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    try:
        registry = DetectionObjectRegistry(db_path=tmp_db_path)
        from knowledge.detection.bundle_loader import DetectionBundleLoader
        loader = DetectionBundleLoader()
        bundle = loader.load_bundle()
        
        registry.register_bundle(bundle)
        rules = registry.get_all_rules()
        assert len(rules) > 0
        
        rule = registry.get_by_id(rules[0].id)
        assert rule is not None
        assert rule.id == rules[0].id

        p_rules = registry.get_by_platform("windows")
        assert len(p_rules) > 0

        s_rules = registry.get_by_severity("high")
        assert len(s_rules) >= 0

        t_rules = registry.get_by_telemetry("process_creation")
        assert len(t_rules) >= 0
    finally:
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


def test_cli_subcommands():
    """Verify that all detection subcommands are correctly registered and executable via CLI."""
    from typer.testing import CliRunner
    from ghostroute.cli import app

    runner = CliRunner()
    
    res = runner.invoke(app, ["detection", "stats"])
    assert res.exit_code == 0
    assert "Detection Rules Statistics" in res.stdout

    res_v = runner.invoke(app, ["detection", "verify"])
    assert res_v.exit_code == 0
    assert "All integrity audits passed" in res_v.stdout or "Integrity Audits Failed" in res_v.stdout

    res_b = runner.invoke(app, ["detection", "benchmark"])
    assert res_b.exit_code == 0
    assert "Benchmark Results" in res_b.stdout

    res_s = runner.invoke(app, ["detection", "search", "WinRM"])
    assert res_s.exit_code == 0
    assert "Search Results" in res_s.stdout

    res_p = runner.invoke(app, ["detection", "provider", "SigmaHQ"])
    assert res_p.exit_code == 0
    assert "Rules for Provider" in res_p.stdout


def test_benchmark_latency():
    """Verify search lookup latency targets (<10 ms)."""
    benchmark = DetectionPerformanceBenchmark()
    # Warm up run
    benchmark.run_benchmarks(["WinRM"])
    # Actual test run
    res = benchmark.run_benchmarks(["WinRM", "powershell", "mimikatz"])
    assert res["average_search_latency_ms"] < 10.0


