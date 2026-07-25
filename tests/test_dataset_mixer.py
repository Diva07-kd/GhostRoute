"""
Unit tests for hybrid dataset mixing.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from training.dataset_mixer import DatasetMixer


def test_dataset_mixer():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    e1 = CanonicalEvent(event_id="e1", timestamp=base_time, source_type="evtx", src_entity="A", event_type=EventType.logon)
    e2 = CanonicalEvent(event_id="e2", timestamp=base_time, source_type="evtx", src_entity="B", event_type=EventType.logon)
    e3 = CanonicalEvent(event_id="e3", timestamp=base_time, source_type="evtx", src_entity="C", event_type=EventType.logon)

    mixed = DatasetMixer.mix_datasets(
        synthetic=[e1],
        replay=[e2],
        public_data=[e3],
        ratios=(0.40, 0.40, 0.20),
    )

    assert len(mixed) == 3
    assert e1 in mixed
    assert e2 in mixed
    assert e3 in mixed
