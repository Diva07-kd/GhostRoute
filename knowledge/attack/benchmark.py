"""
GhostRoute — MITRE ATT&CK STIX Performance Benchmark
"""

from __future__ import annotations

import time
import sys
from pathlib import Path
from typing import Dict, Any, Union, List
import structlog

from .bundle_loader import ATTACKBundleLoader
from .object_registry import ObjectRegistry
from .index_builder import ATTACKIndexBuilder
from .search_engine import ATTACKSearchEngine
from .relationship_engine import RelationshipEngine

log = structlog.get_logger(__name__)


class ATTACKPerformanceBenchmark:
    """
    Profiles processing throughput, lookups, and memory footprint.
    """

    def run_benchmarks(
        self,
        stix_source: Union[str, Path, Dict[str, Any]],
        test_queries: List[str]
    ) -> Dict[str, Any]:
        """
        Runs performance evaluations.
        """
        results: Dict[str, Any] = {}
        
        # 1. Measure Ingestion & Parse Latency
        loader = ATTACKBundleLoader()
        t0 = time.perf_counter()
        bundle = loader.load_bundle(stix_source)
        t1 = time.perf_counter()
        
        results["ingestion_time_seconds"] = round(t1 - t0, 4)

        # 2. Register & Index Latency
        registry = ObjectRegistry()
        index_builder = ATTACKIndexBuilder()
        rel_engine = RelationshipEngine(registry)
        
        t0 = time.perf_counter()
        registry.register_bundle(bundle)
        rel_engine.build_relationships(bundle)
        index_builder.rebuild_indexes(bundle)
        t1 = time.perf_counter()
        
        results["indexing_time_seconds"] = round(t1 - t0, 4)

        # 3. Search Engine Latency
        search_engine = ATTACKSearchEngine(registry, index_builder)
        t0 = time.perf_counter()
        for q in test_queries:
            search_engine.search(q)
        t1 = time.perf_counter()
        
        avg_search_ms = ((t1 - t0) / max(len(test_queries), 1)) * 1000.0
        results["average_search_latency_ms"] = round(avg_search_ms, 4)

        # 4. Memory Estimation (rough byte count of the registry object)
        import pickle
        try:
            # Serialized byte size estimation
            serialized_size = len(pickle.dumps(bundle))
            results["estimated_memory_size_kb"] = round(serialized_size / 1024.0, 2)
        except Exception:
            results["estimated_memory_size_kb"] = 0.0

        return results
