"""
Unit tests for MITRE Caldera event normalization.
"""

from __future__ import annotations

from training.caldera_adapter import CalderaAdapter


def test_caldera_step_parsing():
    step = {
        "decide": "2026-07-20T10:00:00Z",
        "host": "WS-01",
        "destination": "DC-01",
        "command": "whoami",
        "ability": {
            "technique_id": "T1033",
            "executor": "psh",
        }
    }

    event = CalderaAdapter.parse_caldera_step(step)

    assert event.src_entity == "WS-01"
    assert event.dst_entity == "DC-01"
    assert event.technique_label == "T1033"
    assert event.extra["command_line"] == "whoami"
