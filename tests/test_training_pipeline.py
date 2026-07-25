"""
Unit tests for the hybrid progressive training pipeline execution flow.
"""

from __future__ import annotations

from datetime import UTC, datetime
from training.synthetic_generator import SyntheticGenerator
from training.enterprise_adapter import EnterpriseAnonymizer


def test_progressive_pipeline_flow():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    # 1. Generate synthetic campaigns
    syn_events = SyntheticGenerator.generate_campaign("kerberoasting", base_time, "WS-A", "WS-B")
    assert len(syn_events) == 2

    # 2. Anonymize/Sanitize enterprise telemetry
    anonymizer = EnterpriseAnonymizer()
    sanitized = [anonymizer.sanitize_event(e) for e in syn_events]

    assert sanitized[0].src_entity.startswith("anon_")
    assert sanitized[0].src_entity != "WS-A"
