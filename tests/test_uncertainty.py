"""
Unit tests for uncertainty estimation.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.confidence.evidence_model import EvidenceItem
from ghostroute.confidence.uncertainty import UncertaintyEstimator


def test_uncertainty_penalties():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)
    e1 = EvidenceItem.build("ev1", "logon", "sigma", base_time, "A")
    e2 = EvidenceItem.build("ev2", "process_create", "sysmon", base_time, "A")

    # 1. Clean baseline with sufficient telemetry density
    mult_clean = UncertaintyEstimator.calculate_uncertainty_multiplier(
        items=[e1, e2, e2],  # 3 items
        has_missing_sysmon=False,
        has_missing_firewall=False,
    )

    # 2. Degraded telemetry due to missing logs
    mult_missing = UncertaintyEstimator.calculate_uncertainty_multiplier(
        items=[e1, e2, e2],
        has_missing_sysmon=True,
        has_missing_firewall=True,
    )

    assert mult_clean > mult_missing
    assert 0.10 <= mult_missing < 1.0
