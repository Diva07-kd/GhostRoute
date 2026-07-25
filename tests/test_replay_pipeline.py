"""
Unit tests for Caldera operational log integration.
"""

from __future__ import annotations

from training.replay_pipeline import ReplayPipeline


def test_replay_pipeline_loading():
    op_report = {
        "steps": [
            {
                "decide": "2026-07-20T10:00:00Z",
                "host": "WS-01",
                "command": "ipconfig",
                "ability": {
                    "technique_id": "T1016",
                    "executor": "cmd",
                }
            }
        ]
    }

    events = ReplayPipeline.load_replay_operation(op_report)

    assert len(events) == 1
    assert events[0].src_entity == "WS-01"
    assert events[0].technique_label == "T1016"
