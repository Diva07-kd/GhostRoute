"""
Unit tests for GhostRoute StreamingIngestBus module.
"""

import asyncio
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from ghostroute.detection.engine import DetectionEngine
from ghostroute.detection.schema import DetectionResult
from ghostroute.pipeline.stream_bus import StreamingIngestBus
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def make_test_event(event_id: str) -> CanonicalEvent:
    return CanonicalEvent(
        event_id=event_id,
        timestamp=datetime.now(UTC),
        source_type="lanl",
        src_entity="U6",
        event_type=EventType.process_create,
        process_name="powershell.exe",
    )


@pytest.mark.anyio
async def test_stream_bus_publish_and_process() -> None:
    bus = StreamingIngestBus(max_queue_size=100)

    # Mock detection engine
    mock_engine = MagicMock(spec=DetectionEngine)
    from ghostroute.detection.schema import AnomalyScore
    dummy_res = DetectionResult(
        event_id="s-evt-1",
        timestamp=datetime.now(UTC),
        src_entity="U6",
        dst_entity=None,
        rule_matches=[],
        anomaly_score=AnomalyScore(event_id="s-evt-1", raw_score=0.1, is_anomalous=False),
        campaign_link_prediction=None,
        is_flagged=True,
        confidence_score=0.85,
        severity="HIGH",
    )
    mock_engine.run.return_value = [dummy_res]

    received_results = []
    bus.subscribe(lambda res: received_results.append(res))

    await bus.start(mock_engine, batch_size=2)
    await bus.publish(make_test_event("s-evt-1"))

    # Give worker loop time to process
    await asyncio.sleep(0.3)
    await bus.stop()

    assert len(received_results) == 1
    assert received_results[0].event_id == "s-evt-1"
    assert received_results[0].confidence_score == 0.85
