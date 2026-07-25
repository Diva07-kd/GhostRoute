"""
GhostRoute — Evaluation Knowledge Pack
========================================
Integrates and runs latency/throughput benchmarking and accuracy metrics calculations under BaseKnowledgePack.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional, Dict
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from evaluation.models import BenchmarkResult, ComparisonResult
from evaluation.benchmark_runner import BenchmarkRunner
from evaluation.comparison_engine import ComparisonEngine
from evaluation.statistics import EvaluationStatisticsCompiler
from evaluation.validators import EvaluationValidator
from evaluation.export import EvaluationExporter

log = structlog.get_logger(__name__)


class EvaluationKnowledgePack(BaseKnowledgePack):
    """
    Stateful evaluation and profiling Knowledge Pack.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None

        # Core Engines
        self.runner = BenchmarkRunner()
        self.comparison_engine = ComparisonEngine()
        self.stats_compiler = EvaluationStatisticsCompiler()
        self.validator = EvaluationValidator()
        self.exporter = EvaluationExporter()

        # Stateful maps
        self.benchmarks_map: Dict[str, BenchmarkResult] = {}
        self.query_service = None

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("name", "evaluation"),
                    title=data.get("title", "Evaluation Pack"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Team"),
                    license=data.get("license", "Apache-2.0"),
                    priority=data.get("priority", 170),
                )
            else:
                self._metadata = PackMetadata(
                    name="evaluation",
                    title="Research Benchmarking & Performance Evaluation Engine",
                    description="Profiles correctness, latency, peak memory, and scalability.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=170,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Clear state and reset engines."""
        self.benchmarks_map.clear()
        self._sync_query_service()
        log.info("evaluation_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.benchmarks_map.clear()
        self.status = PackStatus.UNLOADED
        return True

    def _sync_query_service(self) -> None:
        from evaluation.query import EvaluationQueryService
        self.query_service = EvaluationQueryService(
            benchmarks_map=self.benchmarks_map,
            scalability_profiler=self.runner.scalability_profiler
        )

    def execute_evaluation(self, dataset_type: str = "mordor") -> BenchmarkResult:
        """Execute profiling benchmark run and register in state maps."""
        result = self.runner.run_benchmark(dataset_type)
        
        self.benchmarks_map[result.benchmark_id] = result
        self._sync_query_service()

        log.info(
            "evaluation_benchmark_completed_successfully",
            benchmark_id=result.benchmark_id,
            dataset=result.dataset_name,
            events=result.events_count
        )
        return result

    def validate_contents(self) -> List[str]:
        """Audit active benchmark results for correctness and precision limits."""
        errors = []
        for res in self.benchmarks_map.values():
            errors.extend(self.validator.validate_result(res))
        return errors

    def get_statistics(self) -> Any:
        """Aggregate evaluation KPI run averages."""
        return self.stats_compiler.compile_statistics(list(self.benchmarks_map.values()))
