"""
Unit tests for attack injection logic.
"""

from __future__ import annotations

from datetime import UTC, datetime
from evaluation.attack_injector import AttackInjector


def test_attack_injection_consistency():
    start = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)
    events = AttackInjector.generate_rdp_path(start, "victim-srv", "domain-controller")

    # Should produce exactly 4 events matching the template
    assert len(events) == 4
    # Check chronological consistency
    for i in range(len(events) - 1):
        assert events[i].timestamp < events[i+1].timestamp
    # DC should be in target
    assert events[2].dst_entity == "domain-controller"
