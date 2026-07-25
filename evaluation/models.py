"""
GhostRoute — Evaluation Pydantic Models
=========================================
Immutable Pydantic models for throughput, latencies, accuracy matrices,
scalabilities, and subsystem comparison results.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Enforces immutability for all configurations."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class MetricSummary(BaseModelConfig):
    """Execution performance stats."""

    latency_ms: float = Field(..., description="Latency per operation in milliseconds")
    throughput_eps: float = Field(..., description="Throughput in events per second")
    memory_mb: float = Field(..., description="Resident memory size in Megabytes")
    cpu_percent: float = Field(..., description="CPU percentage consumed")


class DetectionMetrics(BaseModelConfig):
    """Quality and correctness scores for detections."""

    precision: float = Field(..., description="Precision ratio")
    recall: float = Field(..., description="Recall ratio")
    f1_score: float = Field(..., description="F1 validation score")
    roc_auc: Optional[float] = Field(default=None, description="Receiver Operating Characteristic Area")
    pr_auc: Optional[float] = Field(default=None, description="Precision-Recall Area under curve")
    fpr: float = Field(..., description="False Positive Rate")
    fnr: float = Field(..., description="False Negative Rate")


class GraphMetrics(BaseModelConfig):
    """Metrics for Attack Graph reconstruction."""

    node_count: int = Field(..., description="Number of nodes inside built graph")
    edge_count: int = Field(..., description="Number of correlation edges")
    build_time_ms: float = Field(..., description="Graph generation duration in milliseconds")
    completeness_score: float = Field(..., description="Graph completeness index")


class IncidentMetrics(BaseModelConfig):
    """Metrics for Incident Builder."""

    incident_count: int = Field(..., description="Number of generated incidents")
    generation_time_ms: float = Field(..., description="Triage construction time in ms")
    consistency_score: float = Field(..., description="Timeline chronological validation score")


class SOARMetrics(BaseModelConfig):
    """Metrics for Playbook Orchestration."""

    playbook_selection_time_ms: float = Field(..., description="Playbook selector time in ms")
    planning_time_ms: float = Field(..., description="Sequence execution planning time in ms")
    actions_count: int = Field(..., description="Prescribed automation steps count")


class ComparisonResult(BaseModelConfig):
    """Side-by-side comparison between Detection strategies."""

    subsystem: str = Field(..., description="Subsystem layer name")
    rule_engine_perf: MetricSummary = Field(..., description="Rule engine metrics")
    ml_engine_perf: MetricSummary = Field(..., description="ML engine metrics")
    hybrid_perf: MetricSummary = Field(..., description="Hybrid fusion metrics")


class BenchmarkResult(BaseModelConfig):
    """Consolidated research evaluation results."""

    benchmark_id: str = Field(default_factory=lambda: f"bench--{uuid.uuid4()}")
    timestamp: str = Field(..., description="ISO running timestamp")
    dataset_name: str = Field(..., description="Evaluated dataset identifier")
    events_count: int = Field(..., description="Dataset record count")
    performance: MetricSummary = Field(..., description="Consolidated latency and throughput metrics")
    detections: DetectionMetrics = Field(..., description="Accuracy metrics")
    graph: GraphMetrics = Field(..., description="Attack graph statistics")
    incident: IncidentMetrics = Field(..., description="Incident builder quality metrics")
    soar: SOARMetrics = Field(..., description="SOAR response statistics")
