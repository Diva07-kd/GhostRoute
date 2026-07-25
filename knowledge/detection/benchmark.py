"""
GhostRoute — Detection Performance Benchmark Runner
"""

from __future__ import annotations

import time
import os
import tempfile
import sys
from pathlib import Path
from typing import Dict, Any, List
import structlog

from .bundle_loader import DetectionBundleLoader
from .object_registry import DetectionObjectRegistry
from .search_engine import DetectionSearchEngine

log = structlog.get_logger(__name__)


class DetectionPerformanceBenchmark:
    """
    Profiles ingestion, parsing, normalization throughput, lookups, and memory footprint.
    """

    def run_benchmarks(self, test_queries: List[str]) -> Dict[str, Any]:
        results = {}

        # 1. Ingestion & Normalization benchmark on the fallback dataset
        loader = DetectionBundleLoader()
        t0 = time.perf_counter()
        bundle = loader.load_bundle()
        t1 = time.perf_counter()
        results["ingestion_and_normalization_time_seconds"] = round(t1 - t0, 4)
        results["rules_loaded_count"] = len(bundle.rules)

        rps = len(bundle.rules) / max(t1 - t0, 0.0001)
        results["ingestion_throughput_rules_per_second"] = round(rps, 2)

        # Use an isolated temporary database for indexing benchmark to avoid clearing production data
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            temp_db_path = tmp.name

        try:
            temp_registry = DetectionObjectRegistry(db_path=temp_db_path)
            t0 = time.perf_counter()
            temp_registry.register_bundle(bundle)
            t1 = time.perf_counter()
            results["indexing_time_seconds"] = round(t1 - t0, 4)

            # 2. Search latency benchmark on the actual production registry
            prod_registry = DetectionObjectRegistry()
            prod_bundle = prod_registry.get_bundle()
            
            eval_registry = prod_registry if prod_bundle else temp_registry
            eval_bundle = prod_bundle if prod_bundle else bundle

            from .index_builder import DetectionIndexBuilder
            idx = DetectionIndexBuilder()
            idx.rebuild_indexes(eval_bundle)
            searcher = DetectionSearchEngine(eval_registry, idx)
            
            t0 = time.perf_counter()
            for q in test_queries:
                searcher.search(q)
            t1 = time.perf_counter()
            
            avg_search_ms = ((t1 - t0) / max(len(test_queries), 1)) * 1000.0
            results["average_search_latency_ms"] = round(avg_search_ms, 4)

            import pickle
            try:
                serialized_size = len(pickle.dumps(eval_bundle))
                results["estimated_memory_size_kb"] = round(serialized_size / 1024.0, 2)
            except Exception:
                results["estimated_memory_size_kb"] = 0.0
                
            # Populate DB size metric
            if prod_bundle:
                prod_db_path = prod_registry.db_path
                if os.path.exists(prod_db_path):
                    results["sqlite_db_size_mb"] = round(os.path.getsize(prod_db_path) / (1024.0 * 1024.0), 2)
                else:
                    results["sqlite_db_size_mb"] = 0.0
            else:
                if os.path.exists(temp_db_path):
                    results["sqlite_db_size_mb"] = round(os.path.getsize(temp_db_path) / (1024.0 * 1024.0), 2)
                else:
                    results["sqlite_db_size_mb"] = 0.0
        finally:
            if os.path.exists(temp_db_path):
                try:
                    os.remove(temp_db_path)
                except Exception:
                    pass

        return results
