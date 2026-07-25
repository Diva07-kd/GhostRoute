"""
Unit tests for evidence quality metrics.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.confidence.evidence_model import EvidenceItem
from ghostroute.confidence.evidence_quality import EvidenceQualityEvaluator


def test_evidence_quality_metrics():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    e1 = EvidenceItem.build("ev1", "logon", "sigma", base_time, "A")
    e2 = EvidenceItem.build("ev2", "process_create", "sysmon", base_time, "A")

    # 1. Telemetry completeness
    completeness = EvidenceQualityEvaluator.calculate_completeness([e1, e2], ["logon", "process_create", "network_connection"])
    assert completeness == 2/3

    # 2. Freshness decay
    freshness = EvidenceQualityEvaluator.calculate_freshness([e1], base_time)
    assert freshness == 1.0

    # 3. Cross source confirmation
    cross_boost = EvidenceQualityEvaluator.calculate_cross_source_confirmation([e1, e2])
    assert cross_boost == 0.85  # two distinct sources: sigma and sysmon
