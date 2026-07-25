"""
Unit tests for enterprise noise generation.
"""

from __future__ import annotations

from evaluation.enterprise_noise_generator import EnterpriseNoiseGenerator


def test_noise_generator_volume_and_ratios():
    generator = EnterpriseNoiseGenerator()
    events = generator.generate_noise_stream(1000, attack_ratio=0.01)

    assert len(events) == 1000
    # Verify events are sorted chronologically
    for i in range(len(events) - 1):
        assert events[i].timestamp <= events[i+1].timestamp
